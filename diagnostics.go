package main

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mozziexwz/gameboost/internal/store"
)

func diagnosticProxyLine(enabled bool, local string) string {
	return fmt.Sprintf("系统代理开关：%t，本地监听：%s", enabled, local)
}

func diagnosticRuleLines(settings store.Settings, running []string) []string {
	if settings.Mode == store.ModeGlobal {
		return []string{
			"代理模式：全局模式",
			fmt.Sprintf("严格防泄露：%t", settings.StrictGlobal),
			"排除程序：" + strings.Join(settings.ExcludedProcesses, "、"),
			"排除文件夹：" + strings.Join(settings.ExcludedFolders, "、"),
			"自定义直连网段：" + strings.Join(settings.GlobalDirectCIDRs, "、"),
			"内置直连网段：" + strings.Join(store.BuiltinDirectCIDRs(), "、"),
		}
	}
	if settings.Mode == store.ModeIP {
		return []string{"代理模式：IP 模式", "目标 IP：" + strings.Join(settings.Targets, "、")}
	}
	return []string{
		"代理模式：进程模式",
		"加速进程：" + strings.Join(settings.Processes, "、"),
		"加速文件夹：" + strings.Join(settings.ProcessFolders, "、"),
		"运行中的加速进程：" + strings.Join(running, "、"),
	}
}

// writeDiagnostics writes a support bundle: the system summary, settings, a
// list of proxy configurations (names and entrances only, never their
// contents or passwords) and the launcher logs, which are masked already.
func writeDiagnostics(w io.Writer, layout store.Layout, summary []string) error {
	zw := zip.NewWriter(w)
	add := func(name string, data []byte) error {
		f, err := zw.Create(name)
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		return err
	}

	if err := add("system.txt", []byte(strings.Join(summary, "\r\n")+"\r\n")); err != nil {
		return err
	}
	if b, err := os.ReadFile(layout.Settings); err == nil {
		if err := add("settings.json", b); err != nil {
			return err
		}
	}

	var lines []string
	if list, err := layout.ListConfigs(); err != nil {
		lines = append(lines, "无法读取配置目录："+err.Error())
	} else {
		for _, c := range list {
			if c.Err != nil {
				lines = append(lines, fmt.Sprintf("%s　无效：%v", c.Name, c.Err))
				continue
			}
			lines = append(lines, fmt.Sprintf("%s　方案 %s　入口 %s", c.Name, c.Profile, c.Entrance))
		}
	}
	if err := add("configs.txt", []byte(strings.Join(lines, "\r\n")+"\r\n")); err != nil {
		return err
	}

	logs, _ := filepath.Glob(filepath.Join(layout.Logs, "launcher-*.log"))
	sort.Strings(logs)
	for _, path := range logs {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if err := add("logs/"+filepath.Base(path), b); err != nil {
			return err
		}
	}
	return zw.Close()
}
