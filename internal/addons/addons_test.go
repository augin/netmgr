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
