package handlers

import "testing"

func TestIsoColumns(t *testing.T) {
	c := isoColumns([]int{0, 50, 100}, []int{0, 50, 1}, 20, 10, 30, 200)
	if len(c) != 3 || c[0].H != 3 || c[1].H != 100 || c[2].H != 200 {
		t.Fatalf("heights %+v", c)
	}
	if !c[2].Top || c[1].Top || c[1].Bad != 100 || c[2].Bad != 3 || c[0].Bad != 0 {
		t.Errorf("errors and the highest one %+v", c)
	}
	for _, e := range isoColumns([]int{0, 0}, nil, 20, 10, 30, 200) {
		if e.Top || e.H != 3 {
			t.Errorf("a day without requests %+v", e)
		}
	}
}

func TestParseEmailLogin(t *testing.T) {
	rows, url := parseEmailLogin("OpenPanel URL: https://panel.example.com:2083/ | username: bob | password: se:cret")
	if len(rows) != 3 || url != "https://panel.example.com:2083/" || rows[2].Value != "se:cret" {
		t.Errorf("rows %v, url %q", rows, url)
	}
	for _, m := range []string{"Hello", "OpenPanel URL: x | username: bob", "OpenPanel URL: x | username: bob | password: a | b"} {
		if rows, _ := parseEmailLogin(m); rows != nil {
			t.Errorf("%q gave %v", m, rows)
		}
	}
}

func TestTrafficBarsForEmail(t *testing.T) {
	v := &summaryTrafficView{hours: [][2]int{{0, 0}, {100, 50}, {100, 0}}}
	b := v.Bars()
	if b[0].High != 2 || b[1].High != 40 || b[1].Bad != 40 || !b[1].Top || b[2].Top {
		t.Errorf("bars %+v", b)
	}
}
