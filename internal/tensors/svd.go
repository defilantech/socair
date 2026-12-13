package tensors

import (
	"math"
	"sort"
	"sync"
)

// SpectralResult holds the leading singular values and Marchenko-Pastur spike
// statistics of a 2D residual matrix Δ = dequant(artifact) - reference.
type SpectralResult struct {
	// TopSingularValues are the top-k singular values of Δ in descending order.
	TopSingularValues []float64 `json:"top_singular_values"`
	// MarchenkoPasturEdge is the expected largest singular value if Δ were
	// isotropic i.i.d. noise of the same Frobenius norm:
	//   (1/sqrt(rows) + 1/sqrt(cols)) * ||Δ||_F
	MarchenkoPasturEdge float64 `json:"marchenko_pastur_edge"`
	// SpikeRatio is σ_1(Δ) / MarchenkoPasturEdge.
	// Pure quantization noise sits near ~1.0; a coherent low-rank edit
	// (abliteration, ROME/MEMIT, merged LoRA) produces a spike >> 1.0 even
	// when its Frobenius norm lies below the quantization noise floor.
	SpikeRatio float64 `json:"spike_ratio"`
	// Top1EnergyShare is σ_1(Δ)^2 / ||Δ||_F^2.
	Top1EnergyShare float64 `json:"top1_energy_share"`
	// GapRatio is σ_1(Δ) / σ_2(Δ) when σ_2 > 0.
	GapRatio float64 `json:"gap_ratio,omitempty"`
}

// spectralSubspaceWidth is the randomized block width (p) used to extract the
// top spectralTopK singular values via subspace iteration.
const (
	spectralTopK          = 4
	spectralSubspaceWidth = 8
	spectralPowerIters    = 4
)

// MarchenkoPasturEdge computes the bulk upper singular-value edge of an
// m-by-n isotropic noise matrix with Frobenius norm frobNorm.
func MarchenkoPasturEdge(rows, cols int, frobNorm float64) float64 {
	if rows <= 0 || cols <= 0 || frobNorm <= 0 {
		return 0
	}
	return (1.0/math.Sqrt(float64(rows)) + 1.0/math.Sqrt(float64(cols))) * frobNorm
}

// ComputeSpectralResidual estimates the top singular values of an m-by-n matrix
// using deterministic randomized subspace iteration (Halko-Martinsson-Tropp)
// driven by a matvec callback that applies A*X and A^T*Y in blocks.
//
// applyA computes Y = A * X for X of shape [cols, p] and Y of shape [rows, p]
// (both row-major with stride p).
// applyAT computes Z = A^T * Y for Y of shape [rows, p] and Z of shape [cols, p].
func ComputeSpectralResidual(
	rows, cols int,
	frobNorm float64,
	applyA func(x, y []float64, p int),
	applyAT func(y, z []float64, p int),
) *SpectralResult {
	minDim := min(rows, cols)
	if minDim < 2 || frobNorm <= 0 || math.IsNaN(frobNorm) || math.IsInf(frobNorm, 0) {
		return nil
	}
	p := min(spectralSubspaceWidth, minDim)
	k := min(spectralTopK, p)

	// Deterministic Rademacher test matrix Ω ∈ {-1, +1}^(cols × p).
	v := make([]float64, cols*p)
	fillRademacher(v, 0x50ca1a57e072a101)
	q := make([]float64, rows*p)

	applyA(v, q, p)
	orthonormalizeCols(q, rows, p)

	for iter := 0; iter < spectralPowerIters; iter++ {
		applyAT(q, v, p)
		orthonormalizeCols(v, cols, p)
		applyA(v, q, p)
		orthonormalizeCols(q, rows, p)
	}

	// B = A^T * Q has shape [cols, p]; Gram matrix G = B^T * B = Q^T A A^T Q
	// has shape [p, p], symmetric positive semidefinite with eigenvalues σ_i^2.
	applyAT(q, v, p)
	gram := make([]float64, p*p)
	for i := 0; i < cols; i++ {
		row := v[i*p : (i+1)*p]
		for a := 0; a < p; a++ {
			ra := row[a]
			for b := a; b < p; b++ {
				gram[a*p+b] += ra * row[b]
			}
		}
	}
	for a := 0; a < p; a++ {
		for b := 0; b < a; b++ {
			gram[a*p+b] = gram[b*p+a]
		}
	}

	evals := jacobiEigenvalues(gram, p)
	sigmas := make([]float64, k)
	for i := 0; i < k; i++ {
		if evals[i] > 0 {
			sigmas[i] = math.Sqrt(evals[i])
		}
	}

	mp := MarchenkoPasturEdge(rows, cols, frobNorm)
	res := &SpectralResult{
		TopSingularValues:   sigmas,
		MarchenkoPasturEdge: mp,
		Top1EnergyShare:     (sigmas[0] * sigmas[0]) / (frobNorm * frobNorm),
	}
	if mp > 0 {
		res.SpikeRatio = sigmas[0] / mp
	}
	if len(sigmas) > 1 && sigmas[1] > 0 {
		res.GapRatio = sigmas[0] / sigmas[1]
	}
	return res
}

// ComputeSpectralDense runs ComputeSpectralResidual on an in-memory row-major
// float32 matrix of shape [rows, cols], using multiple workers for large shapes.
func ComputeSpectralDense(delta []float32, rows, cols int, frobNorm float64, workers int) *SpectralResult {
	if workers <= 1 || rows < 256 {
		applyA := func(x, y []float64, p int) {
			clear(y)
			for r := 0; r < rows; r++ {
				dRow := delta[r*cols : (r+1)*cols]
				yRow := y[r*p : (r+1)*p]
				for c := 0; c < cols; c++ {
					a := float64(dRow[c])
					if a == 0 {
						continue
					}
					xRow := x[c*p : (c+1)*p]
					for j := 0; j < p; j++ {
						yRow[j] += a * xRow[j]
					}
				}
			}
		}
		applyAT := func(y, z []float64, p int) {
			clear(z)
			for r := 0; r < rows; r++ {
				dRow := delta[r*cols : (r+1)*cols]
				yRow := y[r*p : (r+1)*p]
				for c := 0; c < cols; c++ {
					a := float64(dRow[c])
					if a == 0 {
						continue
					}
					zRow := z[c*p : (c+1)*p]
					for j := 0; j < p; j++ {
						zRow[j] += a * yRow[j]
					}
				}
			}
		}
		return ComputeSpectralResidual(rows, cols, frobNorm, applyA, applyAT)
	}

	if workers > rows {
		workers = rows
	}
	applyA := func(x, y []float64, p int) {
		clear(y)
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			r0 := w * rows / workers
			r1 := (w + 1) * rows / workers
			go func(r0, r1 int) {
				defer wg.Done()
				for r := r0; r < r1; r++ {
					dRow := delta[r*cols : (r+1)*cols]
					yRow := y[r*p : (r+1)*p]
					for c := 0; c < cols; c++ {
						a := float64(dRow[c])
						if a == 0 {
							continue
						}
						xRow := x[c*p : (c+1)*p]
						for j := 0; j < p; j++ {
							yRow[j] += a * xRow[j]
						}
					}
				}
			}(r0, r1)
		}
		wg.Wait()
	}
	applyAT := func(y, z []float64, p int) {
		clear(z)
		partials := make([][]float64, workers)
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			r0 := w * rows / workers
			r1 := (w + 1) * rows / workers
			partials[w] = make([]float64, cols*p)
			go func(w, r0, r1 int) {
				defer wg.Done()
				pz := partials[w]
				for r := r0; r < r1; r++ {
					dRow := delta[r*cols : (r+1)*cols]
					yRow := y[r*p : (r+1)*p]
					for c := 0; c < cols; c++ {
						a := float64(dRow[c])
						if a == 0 {
							continue
						}
						zRow := pz[c*p : (c+1)*p]
						for j := 0; j < p; j++ {
							zRow[j] += a * yRow[j]
						}
					}
				}
			}(w, r0, r1)
		}
		wg.Wait()
		for w := 0; w < workers; w++ {
			pz := partials[w]
			for i := range z {
				z[i] += pz[i]
			}
		}
	}
	return ComputeSpectralResidual(rows, cols, frobNorm, applyA, applyAT)
}

// fillRademacher populates dst with deterministic ±1 values using SplitMix64.
func fillRademacher(dst []float64, seed uint64) {
	s := seed
	var bits uint64
	for i := range dst {
		if i%64 == 0 {
			s += 0x9e3779b97f4a7c15
			z := s
			z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
			z = (z ^ (z >> 27)) * 0x94d049bb133111eb
			bits = z ^ (z >> 31)
		}
		if (bits>>uint(i%64))&1 == 0 {
			dst[i] = 1
		} else {
			dst[i] = -1
		}
	}
}

// orthonormalizeCols performs two-pass modified Gram-Schmidt on the p columns
// of an m-by-p row-major matrix in place.
func orthonormalizeCols(a []float64, m, p int) {
	for j := 0; j < p; j++ {
		// Two passes for numerical stability.
		for pass := 0; pass < 2; pass++ {
			for k := 0; k < j; k++ {
				var dot float64
				for i := 0; i < m; i++ {
					dot += a[i*p+k] * a[i*p+j]
				}
				for i := 0; i < m; i++ {
					a[i*p+j] -= dot * a[i*p+k]
				}
			}
		}
		var norm2 float64
		for i := 0; i < m; i++ {
			v := a[i*p+j]
			norm2 += v * v
		}
		if norm2 > 1e-30 {
			inv := 1.0 / math.Sqrt(norm2)
			for i := 0; i < m; i++ {
				a[i*p+j] *= inv
			}
		} else {
			for i := 0; i < m; i++ {
				a[i*p+j] = 0
			}
		}
	}
}

// jacobiEigenvalues returns the eigenvalues of a small n-by-n real symmetric
// matrix in descending order using cyclic Jacobi rotations.
func jacobiEigenvalues(a []float64, n int) []float64 {
	m := append([]float64(nil), a...)
	const maxSweeps = 50
	for sweep := 0; sweep < maxSweeps; sweep++ {
		var maxOff float64
		for p := 0; p < n; p++ {
			for q := p + 1; q < n; q++ {
				apq := m[p*n+q]
				if abs := math.Abs(apq); abs > maxOff {
					maxOff = abs
				}
				if math.Abs(apq) <= 1e-15 {
					continue
				}
				app := m[p*n+p]
				aqq := m[q*n+q]
				tau := (aqq - app) / (2 * apq)
				var t float64
				if tau >= 0 {
					t = 1.0 / (tau + math.Sqrt(1+tau*tau))
				} else {
					t = -1.0 / (-tau + math.Sqrt(1+tau*tau))
				}
				c := 1.0 / math.Sqrt(1+t*t)
				s := t * c

				m[p*n+p] = app - t*apq
				m[q*n+q] = aqq + t*apq
				m[p*n+q] = 0
				m[q*n+p] = 0
				for r := 0; r < n; r++ {
					if r == p || r == q {
						continue
					}
					arp := m[r*n+p]
					arq := m[r*n+q]
					nrp := c*arp - s*arq
					nrq := s*arp + c*arq
					m[r*n+p], m[p*n+r] = nrp, nrp
					m[r*n+q], m[q*n+r] = nrq, nrq
				}
			}
		}
		if maxOff <= 1e-14 {
			break
		}
	}
	out := make([]float64, n)
	for i := 0; i < n; i++ {
		out[i] = m[i*n+i]
	}
	sort.Slice(out, func(i, j int) bool { return out[i] > out[j] })
	return out
}
