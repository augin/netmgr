package addons

import (
	"strings"
	"testing"
)

func TestFircAddonInstallScript(t *testing.T) {
	a, ok := Find("firc")
	if !ok {
		t.Fatal("компонент firc не найден в каталоге")
	}
	if a.Method != MethodAPT || len(a.Packages) != 1 || a.Packages[0] != "firc" {
		t.Errorf("firc: метод %q, пакеты %v", a.Method, a.Packages)
	}

	install := script(a, "install")
	for _, want := range []string{"deb.augin.ru", "signing-key.gpg", "apt-get -o APT::Sandbox::User=root install -y --no-install-recommends firc"} {
		if !strings.Contains(install, want) {
			t.Errorf("установка firc без %q", want)
		}
	}

	remove := script(a, "remove")
	if strings.Contains(remove, "deb.augin.ru") {
		t.Error("удаление не должно подключать репозиторий")
	}
	if !strings.Contains(remove, "remove -y firc") {
		t.Errorf("удаление firc: %s", remove)
	}
}

func TestOtherAddonsUnchanged(t *testing.T) {
	a, _ := Find("qrencode")
	if strings.Contains(script(a, "install"), "deb.augin.ru") {
		t.Error("репозиторий firc подключается только для firc")
	}
}

func TestUpdateScripts(t *testing.T) {
	firc, _ := Find("firc")
	up := script(firc, "update")
	for _, want := range []string{
		"deb.augin.ru",
		"install -y --only-upgrade --no-install-recommends firc",
	} {
		if !strings.Contains(up, want) {
			t.Errorf("обновление firc без %q:\n%s", want, up)
		}
	}
	q, _ := Find("qrencode")
	qup := script(q, "update")
	if strings.Contains(qup, "deb.augin.ru") {
		t.Error("репозиторий firc подключён при обновлении qrencode")
	}
	if !strings.Contains(qup, "install -y --only-upgrade --no-install-recommends qrencode") {
		t.Errorf("обновление qrencode: %s", qup)
	}
	awg, _ := Find("amneziawg")
	if script(awg, "update") != scriptSource {
		t.Error("обновление AmneziaWG должно пересобирать последние теги")
	}
}

func TestUpdateParsingHelpers(t *testing.T) {
	policy := `firc:
  Installed: 0.9.2-linux-1
  Candidate: 0.9.3-linux-1
  Version table:
 *** 0.9.2-linux-1 100
        100 /var/lib/dpkg/status
`
	if got := parseAptCandidate(policy); got != "0.9.3-linux-1" {
		t.Errorf("parseAptCandidate: %q", got)
	}
	if got := parseAptCandidate("pkg:\n  Candidate: (none)\n"); got != "(none)" {
		t.Errorf("parseAptCandidate (none): %q", got)
	}
	tags := parseRemoteTags("aaa\trefs/tags/v3.1.20260906\nbbb\trefs/tags/v3.1.20261113\nccc\trefs/tags/v3.1.20261113-02\n")
	if len(tags) != 3 {
		t.Fatalf("parseRemoteTags: %v", tags)
	}
	if !tagLess("v3.1.20260906", "v3.1.20261113") {
		t.Error("v3.1.20260906 должна быть старше v3.1.20261113")
	}
	if !tagLess("v3.1.20261113", "v3.1.20261113-02") {
		t.Error("v3.1.20261113 должна быть старше суффикса -02")
	}
	if tagLess("v3.1.20261113-02", "v3.1.20261113") {
		t.Error("сравнение тегов не антисимметрично")
	}
	// Проверка сортировки, как в latestRemoteTag.
	got := append([]string{}, tags...)
	for i := 0; i < len(got); i++ {
		for j := i + 1; j < len(got); j++ {
			if tagLess(got[j], got[i]) {
				got[i], got[j] = got[j], got[i]
			}
		}
	}
	if got[len(got)-1] != "v3.1.20261113-02" {
		t.Errorf("старший тег: %v", got)
	}
}

func TestManagerUpdateUnknownAndCache(t *testing.T) {
	m := &Manager{}
	if _, err := m.Update("nope"); err == nil {
		t.Error("обновление неизвестного компонента принято")
	}
	if m.UpdateInfo("firc").Checked {
		t.Error("до проверки update не должен быть checked")
	}
	m.markActionDone(&Job{AddonID: "firc", Action: "update"})
	if info := m.UpdateInfo("firc"); !info.Checked || info.Available {
		t.Errorf("после обновления firc: %+v", info)
	}
	if m.UpdatesCheckedAt().IsZero() == false {
		t.Error("markActionDone не должен выставлять время проверки")
	}
}
