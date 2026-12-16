package warp

// Операции с учётной записью WARP поверх API Cloudflare: привязка
// лицензии WARP+, перевыпуск ключа, регистрация через прокси.
// Перенос логики warpscout/service.go из awg-manager (MIT).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// ApplyLicense привязывает ключ WARP+ (PUT /reg/{id}/account) и
// обновляет тариф в учётной записи.
func ApplyLicense(ctx context.Context, client *http.Client, a *Account, license string) error {
	license = strings.TrimSpace(license)
	if license == "" {
		return errors.New("пустой ключ лицензии")
	}
	if a == nil || a.ID == "" || a.Token == "" {
		return errors.New("нет данных регистрации")
	}
	apiURL := apiBasePrimary + "/reg/" + a.ID + "/account"
	data, err := apiDoBody(ctx, client, http.MethodPut, apiURL, a.Token,
		map[string]string{"license": license})
	if err != nil {
		var se *apiStatusError
		if errors.As(err, &se) {
			switch {
			case se.CFCode == 1046 || strings.Contains(strings.ToLower(se.CFMessage), "invalid license"):
				return errors.New("неверный ключ лицензии WARP+")
			case se.CFCode == 1014 ||
				strings.Contains(strings.ToLower(se.CFMessage), "device limit") ||
				strings.Contains(strings.ToLower(se.CFMessage), "too many"):
				return errors.New("достигнут лимит устройств по ключу WARP+ (максимум 5) — удалите лишние устройства в приложении 1.1.1.1")
			}
		}
		return err
	}
	var meta accountMeta
	_ = json.Unmarshal(data, &meta)
	// Тариф подтверждаем только однозначными признаками (как в awg-manager):
	// квота или явный тип выше free.
	if meta.Quota > 0 || meta.PremiumData > 0 ||
		(meta.AccountType != "" && !strings.EqualFold(meta.AccountType, "free")) {
		a.WarpPlus = true
		if meta.AccountType != "" {
			a.AccountType = meta.AccountType
		}
	}
	return nil
}

// RotateKey меняет ключевую пару на месте (PATCH /reg/{id} {"key": pub}),
// сохраняя регистрацию и слот устройства. Существующим клиентам нужен
// новый .conf.
func RotateKey(ctx context.Context, client *http.Client, a *Account) error {
	if a == nil || a.ID == "" || a.Token == "" {
		return errors.New("нет данных регистрации")
	}
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return err
	}
	apiURL := apiBasePrimary + "/reg/" + a.ID
	var r regResponse
	if err := apiDo(ctx, client, http.MethodPatch, apiURL, a.Token,
		map[string]string{"key": pub}, &r); err != nil {
		return err
	}
	a.PrivateKey = priv
	a.PublicKey = pub
	return nil
}

// RegisterViaProxy регистрирует учётную запись через HTTP-прокси
// (для сетей, где API Cloudflare недоступен напрямую); пустой прокси —
// обычная регистрация.
func RegisterViaProxy(ctx context.Context, proxyURL string) (*Account, error) {
	proxyURL = strings.TrimSpace(proxyURL)
	if proxyURL == "" {
		return Register(ctx, nil)
	}
	u, err := url.Parse(proxyURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("некорректный URL прокси — укажите http:// или https:// адрес")
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
	return Register(ctx, client)
}
