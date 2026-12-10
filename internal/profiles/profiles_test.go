package profiles

import (
	"slices"
	"strings"
	"testing"
)

func TestLegacyV1Processes(t *testing.T) {
	processes := LegacyV1Processes()
	for _, p := range processes {
		if err := ValidateProcessName(p); err != nil {
			t.Fatal(err)
		}
	}
	if len(processes) != 30 {
		t.Fatalf("got %d processes, want the 30 entries reviewed for v1.0.2", len(processes))
	}
	// Without ms-launcher.exe the Steam version's login window stays black.
	for _, p := range []string{"ms-launcher.exe", "DwarfAxe.exe", "MapleBrowser_WZ2.exe", mswWebHelper,
		"BlackXchg.aes", "grap-core64.aes", "grap-communicator64.aes", "grap-updater.aes", "NGService.exe"} {
		if !slices.Contains(processes, p) {
			t.Errorf("%s missing from the list", p)
		}
	}
	for _, p := range []string{"Kaizen v92.exe", "Kaizenv92.exe", "Fantasia.exe", "cefhelper.exe"} {
		if slices.Contains(processes, p) {
			t.Errorf("%s must not be listed by bare name", p)
		}
	}
	if !strings.Contains(mswWebHelper, `\`) {
		t.Errorf("%q must contain a path separator so the core matches the full path", mswWebHelper)
	}
	list := strings.Join(processes, ";")
	if strings.HasSuffix(list, ";") || !strings.Contains(list, "MapleLegends.exe;DreamMS.exe") {
		t.Fatalf("unexpected list %q", list)
	}
}

func TestValidateProcessName(t *testing.T) {
	for _, ok := range []string{"MapleStory.exe", "Kaizen v92.exe", "Maple*.exe", "BlackCipher64.aes"} {
		if err := ValidateProcessName(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", " ", " a.exe", "a.exe;b.exe", "*", "**"} {
		if err := ValidateProcessName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
