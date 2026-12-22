package savedmodel

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func pbVarint(field uint64, v uint64) []byte {
	var out []byte
	out = binary.AppendUvarint(out, (field<<3)|0)
	out = binary.AppendUvarint(out, v)
	return out
}

func pbBytes(field uint64, body []byte) []byte {
	var out []byte
	out = binary.AppendUvarint(out, (field<<3)|2)
	out = binary.AppendUvarint(out, uint64(len(body)))
	return append(out, body...)
}

func buildNode(name, op string, inputs []string, attrs map[string]string, tensorStrs []string) []byte {
	var b []byte
	b = append(b, pbBytes(1, []byte(name))...)
	b = append(b, pbBytes(2, []byte(op))...)
	for _, in := range inputs {
		b = append(b, pbBytes(3, []byte(in))...)
	}
	for k, v := range attrs {
		av := pbBytes(2, []byte(v))
		entry := append(pbBytes(1, []byte(k)), pbBytes(2, av)...)
		b = append(b, pbBytes(5, entry)...)
	}
	if len(tensorStrs) > 0 {
		var tp []byte
		for _, s := range tensorStrs {
			tp = append(tp, pbBytes(8, []byte(s))...)
		}
		av := pbBytes(8, tp)
		entry := append(pbBytes(1, []byte("value")), pbBytes(2, av)...)
		b = append(b, pbBytes(5, entry)...)
	}
	return b
}

func buildSavedModel(nodes [][]byte, funcNodes [][]byte) []byte {
	var gd []byte
	for _, n := range nodes {
		gd = append(gd, pbBytes(1, n)...)
	}
	if len(funcNodes) > 0 {
		var fd []byte
		fd = append(fd, pbBytes(1, pbBytes(1, []byte("evil_fn")))...)
		for _, fn := range funcNodes {
			fd = append(fd, pbBytes(3, fn)...)
		}
		lib := pbBytes(1, fd)
		gd = append(gd, pbBytes(2, lib)...)
	}
	mg := pbBytes(2, gd)
	var sm []byte
	sm = append(sm, pbVarint(1, 1)...)
	sm = append(sm, pbBytes(2, mg)...)
	return sm
}

func TestParseAndSniffSavedModel(t *testing.T) {
	raw := buildSavedModel(
		[][]byte{
			buildNode("x", "Placeholder", nil, nil, nil),
			buildNode("path_const", "Const", nil, nil, []string{"/etc/passwd"}),
			buildNode("read", "ReadFile", []string{"path_const"}, nil, nil),
		},
		[][]byte{
			buildNode("py", "PyFunc", []string{"x"}, map[string]string{"token": "pyfunc_0"}, nil),
		},
	)
	p := filepath.Join(t.TempDir(), "saved_model.pb")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if !Sniff(p) {
		t.Fatal("Sniff returned false for valid saved_model.pb")
	}
	m, err := Read(p)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if m.SchemaVersion != 1 || m.MetaGraphs != 1 || m.Functions != 1 || len(m.Nodes) != 4 {
		t.Fatalf("unexpected model summary: %+v", m)
	}
	if m.Nodes[1].TensorStrs[0] != "/etc/passwd" {
		t.Fatalf("tensor string attr = %v, want [/etc/passwd]", m.Nodes[1].TensorStrs)
	}
	if m.Nodes[3].Op != "PyFunc" || m.Nodes[3].Where != "meta_graph[0]/func:evil_fn" {
		t.Fatalf("function node = %+v", m.Nodes[3])
	}
}
