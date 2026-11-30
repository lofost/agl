// main_geo.go
// ============================================================================
// КОМПОНЕНТ: Проводка автономного гео-движка (internal/geo) в точку входа.
// РОЛЬ: Конфигурация geo из config.C, мост логирования в sys/i18n,
//
//	oneshot-обновление (--geo-update) и промпт первого запуска.
//
// ПРИНЦИП: geo остаётся чистым stdlib-пакетом; вся связка с комплексом — здесь.
// ============================================================================
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"

	"agl/config"
	"agl/i18n"
	"agl/internal/geo"
	"agl/internal/sys"
)

// geoLog — мост событий движка в журнал комплекса (RU/EN через i18n).
// Вне демон-режима дублируем строку в консоль: админ видит прогресс
// ручного обновления и стриминг из промпта первого запуска.
func geoLog(event, level, msg string) {
	code := strings.ToUpper(strings.ReplaceAll(strings.TrimPrefix(event, "geo."), ".", "_"))
	detail := i18n.TrEvent(event)
	if msg != "" {
		detail += " " + msg
	}
	sys.LogAction("GEO", code, level, detail)
	if !daemonMode {
		fmt.Printf("[%s] %s\n", level, detail)
	}
}

// geoCfg — конфигурация движка из центрального конфига.
// Policy читает живой снепшот config.C: смена тумблера в TUI подхватывается
// планировщиком без перезапуска вотчера.
func geoCfg(mode geo.Mode) geo.Config {
	return geo.Config{
		DataDir:    config.DirGeo,
		Mode:       mode,
		Log:        geoLog,
		AutoUpdate: config.C.GeoAutoUpdate,
		UpdateHour: config.C.GeoUpdateHour,
		LockPath:   config.FileGeoUpdateLock,
		Policy:     func() (bool, int) { return config.C.GeoAutoUpdate, config.C.GeoUpdateHour },
	}
}

// startGeoCountry — демон ловушек: country-блок в RAM, горячий путь zero-alloc.
func startGeoCountry() { geo.Start(geoCfg(geo.ModeCountry)) }

// startGeoFull — вотчер: disk-backed обогащение панели + планировщик обновления.
func startGeoFull() { geo.Start(geoCfg(geo.ModeFull)) }

// runGeoUpdateOneshot — тело режима --geo-update. Не возвращается: exit-код результата.
func runGeoUpdateOneshot(configPath, langFlag string) {
	if err := config.LoadConfig(configPath); err != nil {
		fmt.Fprintf(os.Stderr, "AGL geo-update: failed to load config: %v\n", err)
		os.Exit(1)
	}
	lang := config.C.Lang
	if langFlag != "" {
		lang = langFlag
	} else if envLang := os.Getenv("AGL_LANG"); envLang != "" {
		lang = envLang
	}
	if lang != "ru" && lang != "en" {
		lang = "en"
	}
	i18n.InitLanguage(lang)

	if err := geo.RunUpdate(geoCfg(geo.ModeFull)); err != nil {
		fmt.Fprintf(os.Stderr, "AGL geo-update: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("GEO base updated: " + config.FileGeoBin)
	os.Exit(0)
}

// checkAndOfferGeoBase — промпт первого запуска: предлагает загрузить geo-базу.
// Замена устаревшего checkAndInstallGeoTool (apt geoip-bin): комплекс больше
// не зависит от внешней утилиты geoiplookup. Автообновление остаётся ВЫКЛ —
// админ включает его сам в SETTINGS.
func checkAndOfferGeoBase() {
	// Демон не имеет терминала админа: интерактив там = зависший процесс.
	if daemonMode {
		return
	}
	if _, err := os.Stat(config.FileGeoBin); err == nil {
		return // база на месте — ничего не делаем
	}

	sys.LogAction("GEO", "BASE_MISSING", "WARNING", i18n.TrEvent("geo.base_missing"))

	fmt.Print("\033[H\033[2J")
	fmt.Print(headerBanner)
	fmt.Println()

	// EN блок
	fmt.Println("\033[36m" + ">" + "\033[0m" + "\033[33m" + " [ INFO ] " + "\033[0m" + "Geo database not found!")
	fmt.Println("\033[36m" + ">" + "\033[0m" + "\033[33m" + " [ INFO ] " + "\033[0m" + "Countries in logs will be: Unknown")
	fmt.Println()
	fmt.Println("  " + "Download the geo database now? (~120 MB traffic, several minutes)")
	fmt.Println("  " + "Auto-update stays OFF - you can enable it later in SETTINGS.")
	fmt.Println()
	fmt.Println("\033[32m" + "  [ Y ]" + "\033[0m" + " or " + "\033[32m" + "[ ENTER ]" + "\033[0m" + " — Download and install")
	fmt.Println("\033[33m" + "  [ N ]" + "\033[0m" + " — Skip and continue without geo analytics")
	fmt.Println()
	fmt.Println(strings.Repeat("-", 70))
	fmt.Println()

	// RU блок
	fmt.Println("\033[36m" + ">" + "\033[0m" + "\033[33m" + " [ ИНФО ] " + "\033[0m" + "Гео-база комплекса не найдена!")
	fmt.Println("\033[36m" + ">" + "\033[0m" + "\033[33m" + " [ ИНФО ] " + "\033[0m" + "Страны в логах будут: Unknown")
	fmt.Println()
	fmt.Println("  " + "Скачать гео-базу сейчас? (~120 МБ трафика, несколько минут)")
	fmt.Println("  " + "Автообновление останется ВЫКЛЮЧЕННЫМ - включите его позже в SETTINGS.")
	fmt.Println()
	fmt.Println("\033[32m" + "  [ Y ]" + "\033[0m" + " или " + "\033[32m" + "[ ENTER ]" + "\033[0m" + " - Скачать и установить")
	fmt.Println("\033[33m" + "  [ N ]" + "\033[0m" + " — Пропустить и продолжить без гео-аналитики")
	fmt.Print("\nYour choice / Ваш выбор: ")

	reader := bufio.NewReader(os.Stdin)
	input, _ := reader.ReadString('\n')
	input = strings.TrimSpace(strings.ToLower(input))

	if input == "" || input == "y" || input == "yes" || input == "д" || input == "да" {
		fmt.Println("\nЗагрузка гео-базы... / Downloading geo base...")
		self, errSelf := os.Executable()
		if errSelf != nil {
			sys.LogAction("GEO", "FIRST_RUN_FAIL", "ERROR", i18n.TrEventf("geo.first_run_fail", errSelf))
			fmt.Printf("\n❌ %v\n", errSelf)
			time.Sleep(3 * time.Second)
			return
		}
		// Тяжёлая сборка — в коротком дочернем процессе, вывод стримится админу.
		if errRun := sys.RunTimeoutStreamed(900*time.Second, self, "--geo-update"); errRun != nil {
			sys.LogAction("GEO", "FIRST_RUN_FAIL", "ERROR", i18n.TrEventf("geo.first_run_fail", errRun))
			fmt.Printf("\n❌ Ошибка загрузки / Download failed: %v\n", errRun)
			time.Sleep(3 * time.Second)
		} else {
			sys.LogAction("GEO", "FIRST_RUN_OK", "SUCCESS", i18n.TrEvent("geo.first_run_ok"))
			fmt.Println("\n✅ Готово / Done")
			time.Sleep(1 * time.Second)
		}
	} else {
		sys.LogAction("GEO", "FIRST_RUN_DECLINED", "WARNING", i18n.TrEvent("geo.first_run_declined"))
		fmt.Println("\nЗагрузка отложена. Страны в логах: Unknown. / Deferred. Countries in logs: Unknown.")
		time.Sleep(2 * time.Second)
	}
}
