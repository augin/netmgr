// Package signature — генераторы сигнатур I1–I5 (маскировочных пакетов
// AmneziaWG): профили quic_initial, stun, dns, dtls, sip.
//
// Портировано из hoaxisr/awg-manager, internal/signature (лицензия MIT;
// раскладки байтов — из payloadGen, MIT: github.com/Sketchystan1/payloadGen).
// Используется сканером WARP: пакеты отправляются перед рукопожатием,
// чтобы трафик выглядел как протокол приложений.
package signature
