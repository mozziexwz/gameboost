// Package profiles validates program rules and retains the list for v1 settings.
package profiles

import (
	"errors"
	"fmt"
	"strings"
)

// LegacyV1Processes returns the original process list for settings that
// predate editable routing rules.
func LegacyV1Processes() []string {
	return []string{
		"MapleStory.exe",
		"MapleBrowser_WZ2.exe", "msw.exe", "ms-launcher.exe",
		"nexon_launcher.exe", "nexon_client.exe", "nexon_runtime.exe", "nxsteam.exe", "NexonPlug.exe",
		"NGM.exe", "NGM64.exe", "NMService.exe", "SIG.exe", "DwarfAxe.exe", mswWebHelper,
		"NGService.exe", "NGClient64.aes", "NGCLIENT.AES",
		"grap-core64.aes", "grap-communicator64.aes", "grap-updater.aes",
		"BlackCipher64.aes", "BlackCall64.aes", "BlackXchg.aes",
		"UnityCrashHandler64.exe", "CrashReportClient.exe",
		"MapleRoyals.exe", "mr.dll", "MapleLegends.exe", "DreamMS.exe",
	}
}

// mswWebHelper is MapleStory Worlds' web view helper. Other apps use the name
// cefhelper.exe too, so it is matched by path: the core compares a pattern
// containing a backslash with the full image path, and RunningMatches skips
// this wildcard, so it never counts as a running game either.
const mswWebHelper = `*\ToyWebView\cefhelper.exe`

// ValidateProcessName rejects entries that would change the meaning of the
// semicolon-separated list or match everything.
func ValidateProcessName(name string) error {
	trimmed := strings.TrimSpace(name)
	switch {
	case trimmed == "":
		return errors.New("进程名不能为空")
	case trimmed != name:
		return fmt.Errorf("进程名首尾不能有空格：%q", name)
	case strings.ContainsAny(name, ",;\"\x00\r\n\t"):
		return fmt.Errorf("进程名或路径包含无效字符：%q", name)
	case strings.Trim(name, "*") == "":
		return fmt.Errorf("进程名不能只有通配符：%q", name)
	case strings.EqualFold(name, "ANY"):
		return errors.New("请填写具体进程名或路径，不能使用 ANY 匹配全部程序")
	}
	return nil
}
