// netmgr — веб-панель управления сетью Debian:
// интерфейсы, маршрутизация, NAT и проброс портов.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"netmgr/internal/audit"
	"netmgr/internal/auth"
	"netmgr/internal/config"
	"netmgr/internal/firewall"
	"netmgr/internal/netroute"
	"netmgr/internal/server"
	"netmgr/internal/sysctlx"
)

const version = "1.0.108"

func main() {
	log.SetFlags(log.Ldate | log.Ltime | log.Lmsgprefix)
	log.SetPrefix("netmgr: ")

	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "serve":
		cmdServe(os.Args[2:])
	case "passwd":
		cmdPasswd(os.Args[2:])
	case "hash":
		cmdHash(os.Args[2:])
	case "print-rules":
		cmdPrintRules(os.Args[2:])
	case "apply-routes":
		cmdApplyRoutes(os.Args[2:])
	case "version":
		fmt.Println("netmgr", version)
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "неизвестная команда: %s\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `netmgr — веб-панель управления сетью Debian

Использование:
  netmgr serve [-config /etc/netmgr/config.json]   запуск службы (порты 80 и 443)
  netmgr passwd [-config PATH]                    смена пароля администратора
  netmgr hash [пароль]                            вывести хеш пароля
  netmgr print-rules [-config PATH]               показать правила nftables
  netmgr apply-routes [-config PATH]              применить статические маршруты
  netmgr version                                  версия

При первом запуске создаётся конфигурация с случайным паролем администратора.
`)
}

func cmdServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "путь к конфигурационному файлу")
	_ = fs.Parse(args)

	cfg, generatedPassword, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("конфигурация: %v", err)
	}
	if generatedPassword != "" {
		log.Printf("СОЗДАН НОВЫЙ ПАРОЛЬ АДМИНИСТРАТОРА — сохраните его:")
		log.Printf("    пользователь: %s", cfg.Username)
		log.Printf("    пароль:       %s", generatedPassword)
		log.Printf("Пароль можно сменить командой: netmgr passwd -config %s", *cfgPath)
	}
	if err := cfg.EnsureDirs(); err != nil {
		log.Fatalf("каталоги: %v", err)
	}

	state, err := firewall.LoadState(cfg.StateFile)
	if err != nil {
		log.Fatalf("состояние файрвола: %v", err)
	}

	// Согласуем системное состояние с сохранённым.
	if err := sysctlx.SetForwarding(state.Forwarding, cfg.SysctlFile); err != nil {
		log.Printf("внимание: не удалось применить net.ipv4.ip_forward: %v", err)
	}
	if err := sysctlx.SetConntrackAcct(cfg.SysctlFile); err != nil {
		log.Printf("внимание: не удалось включить net.netfilter.nf_conntrack_acct: %v", err)
	}
	engine := &firewall.Engine{NFTBinary: cfg.NFTBinary, RulesFile: cfg.RulesFile}
	if _, err := engine.Apply(state); err != nil {
		log.Printf("внимание: не удалось применить правила nftables: %v", err)
	}

	// Статические маршруты: восстановление при загрузке и скрипт if-up.d.
	exe, _ := os.Executable()
	if exe == "" {
		exe = "/usr/bin/netmgr"
	}
	server.ApplyRoutesAtStartup(state, "/etc/network/if-up.d/netmgr-routes", exe)

	logger := audit.New(cfg.AuditFile)
	logger.Log("system", "-", "service.start", fmt.Sprintf("netmgr %s", version))

	server.Version = version
	srv := server.New(*cfgPath, cfg, state, logger)
	// Правила файрвола для серверов VPN приводим в соответствие их
	// состоянию: сервер мог измениться, пока служба не работала.
	if err := srv.SyncVPNAccess(); err != nil {
		log.Printf("внимание: правила доступа VPN не обновлены: %v", err)
	}
	if err := srv.SyncVPNServerRules(); err != nil {
		log.Printf("внимание: правила серверов VPN не обновлены: %v", err)
	}
	if err := srv.Run(); err != nil {
		log.Fatalf("служба: %v", err)
	}
}

func cmdPasswd(args []string) {
	fs := flag.NewFlagSet("passwd", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "путь к конфигурационному файлу")
	password := fs.String("password", "", "новый пароль (если не указан — будет прочитан из stdin)")
	_ = fs.Parse(args)

	cfg, _, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("конфигурация: %v", err)
	}

	pass := *password
	if pass == "" {
		if isTerminal(os.Stdin) {
			fmt.Fprint(os.Stderr, "Новый пароль: ")
			data, err := readPassword()
			if err != nil {
				log.Fatalf("чтение пароля: %v", err)
			}
			pass = strings.TrimSpace(data)
			fmt.Fprint(os.Stderr, "Повторите пароль: ")
			data2, err := readPassword()
			if err != nil {
				log.Fatalf("чтение пароля: %v", err)
			}
			if pass != strings.TrimSpace(data2) {
				log.Fatalln("пароли не совпадают")
			}
		} else {
			sc := bufio.NewScanner(os.Stdin)
			if sc.Scan() {
				pass = strings.TrimSpace(sc.Text())
			}
		}
	}
	if len(pass) < 12 {
		log.Fatalln("пароль должен содержать не менее 12 символов")
	}
	hash, err := auth.HashPassword(pass)
	if err != nil {
		log.Fatalf("хеширование: %v", err)
	}
	cfg.PasswordHash = hash
	if err := config.Save(*cfgPath, cfg); err != nil {
		log.Fatalf("сохранение: %v", err)
	}
	log.Printf("пароль пользователя %s обновлён", cfg.Username)
}

func cmdHash(args []string) {
	pass := strings.Join(args, " ")
	if pass == "" {
		sc := bufio.NewScanner(os.Stdin)
		if sc.Scan() {
			pass = strings.TrimSpace(sc.Text())
		}
	}
	if pass == "" {
		log.Fatalln("укажите пароль аргументом или через stdin")
	}
	hash, err := auth.HashPassword(pass)
	if err != nil {
		log.Fatalf("хеширование: %v", err)
	}
	fmt.Println(hash)
}

func cmdPrintRules(args []string) {
	fs := flag.NewFlagSet("print-rules", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "путь к конфигурационному файлу")
	_ = fs.Parse(args)

	cfg, _, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("конфигурация: %v", err)
	}
	state, err := firewall.LoadState(cfg.StateFile)
	if err != nil {
		log.Fatalf("состояние: %v", err)
	}
	fmt.Print(firewall.RenderState(state))
}

// cmdApplyRoutes применяет статические маршруты из состояния службы.
// Используется из /etc/network/if-up.d: маршруты через интерфейс
// удаляются ядром при его падении и возвращаются при поднятии.
func cmdApplyRoutes(args []string) {
	fs := flag.NewFlagSet("apply-routes", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "путь к конфигурационному файлу")
	_ = fs.Parse(args)

	cfg, _, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("конфигурация: %v", err)
	}
	state, err := firewall.LoadState(cfg.StateFile)
	if err != nil {
		log.Fatalf("состояние: %v", err)
	}
	enabled := make([]netroute.Route, 0, len(state.Routes))
	for _, route := range state.Routes {
		if route.Enabled {
			enabled = append(enabled, route)
		}
	}
	out, err := netroute.ApplyOnly(enabled)
	if strings.TrimSpace(out) != "" {
		fmt.Println(out)
	}
	if err != nil {
		log.Fatalf("маршруты: %v", err)
	}
}
