//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// profile is stored in %APPDATA%\KeqVPN\profile.json. The password is
// encrypted with DPAPI (current Windows user) when "remember" is enabled.
type profile struct {
	Server      string `json:"server"`
	Username    string `json:"username"`
	Remember    bool   `json:"remember"`
	Insecure    bool   `json:"insecure"`
	PasswordEnc []byte `json:"password_dpapi,omitempty"`
}

func profileDir() string {
	base := os.Getenv("APPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "KeqVPN")
}

func profilePath() string { return filepath.Join(profileDir(), "profile.json") }

func loadProfile() profile {
	var p profile
	b, err := os.ReadFile(profilePath())
	if err != nil {
		return p
	}
	_ = json.Unmarshal(b, &p)
	return p
}

func saveProfile(p profile) error {
	if err := os.MkdirAll(profileDir(), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(profilePath(), b, 0o600)
}

func (p *profile) password() string {
	if len(p.PasswordEnc) == 0 {
		return ""
	}
	plain, err := dpapiUnprotect(p.PasswordEnc)
	if err != nil {
		return ""
	}
	return string(plain)
}

func (p *profile) setPassword(plain string) error {
	if plain == "" {
		p.PasswordEnc = nil
		return nil
	}
	enc, err := dpapiProtect([]byte(plain))
	if err != nil {
		return err
	}
	p.PasswordEnc = enc
	return nil
}

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func dpapiProtect(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, nil
	}
	in := dataBlob{cbData: uint32(len(plain)), pbData: &plain[0]}
	var out dataBlob
	desc, _ := syscall.UTF16PtrFromString("KeqVPN password")
	r, _, callErr := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&in)),
		uintptr(unsafe.Pointer(desc)),
		0, 0, 0,
		1, // CRYPTPROTECT_UI_FORBIDDEN
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return nil, callErr
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	return append([]byte(nil), unsafe.Slice(out.pbData, int(out.cbData))...), nil
}

func dpapiUnprotect(enc []byte) ([]byte, error) {
	if len(enc) == 0 {
		return nil, errors.New("没有保存的密码")
	}
	in := dataBlob{cbData: uint32(len(enc)), pbData: &enc[0]}
	var out dataBlob
	r, _, callErr := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0, 0, 0, 0,
		1, // CRYPTPROTECT_UI_FORBIDDEN
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return nil, callErr
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	return append([]byte(nil), unsafe.Slice(out.pbData, int(out.cbData))...), nil
}
