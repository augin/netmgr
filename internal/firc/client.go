// Package firc — клиент локального API демона firc (маршрутизация по
// доменам). Сокет /run/firc/firc.sock доступен только root: отдельный
// токен не нужен. Ответы хранятся как есть (map), чтобы запись группы
// не теряла поля, которые netmgr не знает.
package firc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

// DefaultSocket — unix-сокет API демона firc.
const DefaultSocket = "/run/firc/firc.sock"

// Client обращается к API демона через unix-сокет.
type Client struct {
	socket string
	http   *http.Client
}

// New создаёт клиент для сокета.
func New(socket string) *Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}
	return &Client{socket: socket, http: &http.Client{Transport: transport, Timeout: 15 * time.Second}}
}

// Available сообщает, создан ли сокет демона (сервис запущен).
func (c *Client) Available() bool {
	_, err := os.Stat(c.socket)
	return err == nil
}

// Error — ошибка API firc с текстом демона.
type Error struct {
	Status int
	Text   string
	Field  string
	Group  string
}

func (e *Error) Error() string { return e.Text }

// do выполняет запрос; out — куда разобрать ответ (может быть nil).
func (c *Client) do(method, path string, query url.Values, body, out any) error {
	full := "http://firc/api/v1" + path
	if len(query) > 0 {
		full += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, full, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("firc недоступен: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		e := &Error{Status: resp.StatusCode}
		var doc struct {
			Error string `json:"error"`
			Field string `json:"field"`
			Group string `json:"group"`
		}
		if json.Unmarshal(data, &doc) == nil && doc.Error != "" {
			e.Text, e.Field, e.Group = doc.Error, doc.Field, doc.Group
		} else {
			e.Text = fmt.Sprintf("firc ответил HTTP %d", resp.StatusCode)
		}
		return e
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("ответ firc: %w", err)
		}
	}
	return nil
}

func saveQuery() url.Values {
	return url.Values{"save": {"true"}}
}

// Groups возвращает группы с правилами.
func (c *Client) Groups() ([]map[string]any, error) {
	var doc struct {
		Groups []map[string]any `json:"groups"`
	}
	err := c.do("GET", "/groups", url.Values{"with_rules": {"true"}}, nil, &doc)
	return doc.Groups, err
}

// Group возвращает одну группу по идентификатору.
func (c *Client) Group(id string) (map[string]any, error) {
	var doc map[string]any
	err := c.do("GET", "/groups/"+id, nil, nil, &doc)
	return doc, err
}

// CreateGroup создаёт группу и сохраняет groups.yaml.
func (c *Client) CreateGroup(group map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.do("POST", "/groups", saveQuery(), group, &out)
	return out, err
}

// UpdateGroup изменяет группу целиком (передаётся полный объект).
func (c *Client) UpdateGroup(id string, group map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.do("PUT", "/groups/"+url.PathEscape(id), saveQuery(), group, &out)
	return out, err
}

// DeleteGroup удаляет группу.
func (c *Client) DeleteGroup(id string) error {
	return c.do("DELETE", "/groups/"+url.PathEscape(id), saveQuery(), nil, nil)
}

// CreateRule добавляет правило в группу.
func (c *Client) CreateRule(groupID string, rule map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.do("POST", "/groups/"+url.PathEscape(groupID)+"/rules", saveQuery(), rule, &out)
	return out, err
}

// UpdateRule изменяет правило группы.
func (c *Client) UpdateRule(groupID, ruleID string, rule map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.do("PUT", "/groups/"+url.PathEscape(groupID)+"/rules/"+url.PathEscape(ruleID), saveQuery(), rule, &out)
	return out, err
}

// DeleteRule удаляет правило группы.
func (c *Client) DeleteRule(groupID, ruleID string) error {
	return c.do("DELETE", "/groups/"+url.PathEscape(groupID)+"/rules/"+url.PathEscape(ruleID), saveQuery(), nil, nil)
}

// Interfaces возвращает интерфейсы, доступные для групп.
func (c *Client) Interfaces() ([]map[string]any, error) {
	var doc struct {
		Interfaces []map[string]any `json:"interfaces"`
	}
	err := c.do("GET", "/system/interfaces", nil, nil, &doc)
	return doc.Interfaces, err
}

// Settings возвращает настройки демона (путь YAML -> значение).
func (c *Client) Settings() (map[string]any, error) {
	var doc map[string]any
	err := c.do("GET", "/system/settings", nil, nil, &doc)
	return doc, err
}

// Netfilter возвращает состояние записи правил netfilter.
func (c *Client) Netfilter() (map[string]any, error) {
	var doc map[string]any
	err := c.do("GET", "/system/netfilter", nil, nil, &doc)
	return doc, err
}

// DNSProxy возвращает состояние DNS-прокси демона.
func (c *Client) DNSProxy() (map[string]any, error) {
	var doc map[string]any
	err := c.do("GET", "/system/dnsproxy", nil, nil, &doc)
	return doc, err
}

// Events возвращает события журнала после номера since.
func (c *Client) Events(since int) (map[string]any, error) {
	var doc map[string]any
	err := c.do("GET", "/system/events", url.Values{"since": {fmt.Sprint(since)}}, nil, &doc)
	return doc, err
}

// DNSStats возвращает счётчики DNS-запросов за сутки; query передаёт
// параметры страницы и фильтра как есть.
func (c *Client) DNSStats(query url.Values) (map[string]any, error) {
	var doc map[string]any
	err := c.do("GET", "/system/dnsstats", query, nil, &doc)
	return doc, err
}

// Restart перезапускает демон.
func (c *Client) Restart() error {
	return c.do("POST", "/system/restart", nil, nil, nil)
}
