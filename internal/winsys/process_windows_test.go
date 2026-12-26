//go:build windows

package winsys

import "testing"

func TestRunningApps(t *testing.T) {
	apps, err := RunningApps()
	if err != nil {
		t.Fatal(err)
	}
	self := 0
	for _, a := range apps {
		if a.Self {
			self++
			if !a.ReadablePath || a.Path == "" {
				t.Fatal("missing own path")
			}
		}
	}
	if self != 1 {
		t.Fatalf("self entries %d", self)
	}
	got := uniqueApps([]RunningApp{
		{Name: "System"}, {Name: "system"},
		{Name: "app.exe", Path: `D:\app.exe`},
		{Name: "APP.exe", Path: `C:\App.exe`},
		{Name: "app.exe", Path: `c:\app.exe`, Self: true},
	})
	if len(got) != 3 || !got[0].Self || !got[0].ReadablePath || got[1].Path != `D:\app.exe` || got[2].ReadablePath || got[2].Name != "System" {
		t.Fatal(got)
	}
}
