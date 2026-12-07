package platform

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	peOptMagic32  = 0x10b
	peOptMagic64  = 0x20b
	peCheckSumOff = 64
	peSubsysOff   = 68
)

// errPESigned indicates a PE binary carries an Authenticode CertificateTable
// (DataDirectory[4].Size > 0) and must not have its header bytes patched.
var errPESigned = errors.New("PE executable is Authenticode-signed")

type pePatchInfo struct {
	PEOffset        int64
	OptOffset       int64
	CheckSumOffset  int64
	SubsystemOffset int64
	Subsystem       uint16
	Signed          bool
	Is64Bit         bool
}

func inspectPEHeader(r io.ReaderAt, size int64) (pePatchInfo, error) {
	if size < 64 {
		return pePatchInfo{}, fmt.Errorf("PE file too small (%d bytes)", size)
	}
	var dos [64]byte
	if _, err := r.ReadAt(dos[:], 0); err != nil {
		return pePatchInfo{}, fmt.Errorf("read DOS header: %w", err)
	}
	if dos[0] != 'M' || dos[1] != 'Z' {
		return pePatchInfo{}, fmt.Errorf("invalid DOS MZ signature")
	}

	peOff := int64(binary.LittleEndian.Uint32(dos[0x3c:0x40]))
	if peOff < 0 || peOff+24 > size {
		return pePatchInfo{}, fmt.Errorf("invalid PE header offset %d", peOff)
	}
	var coffHdr [24]byte
	if _, err := r.ReadAt(coffHdr[:], peOff); err != nil {
		return pePatchInfo{}, fmt.Errorf("read PE/COFF header: %w", err)
	}
	if coffHdr[0] != 'P' || coffHdr[1] != 'E' || coffHdr[2] != 0 || coffHdr[3] != 0 {
		return pePatchInfo{}, fmt.Errorf("invalid PE signature")
	}

	optSize := binary.LittleEndian.Uint16(coffHdr[20:22])
	optOff := peOff + 24
	if optSize < peSubsysOff+2 || optOff+int64(optSize) > size {
		return pePatchInfo{}, fmt.Errorf("invalid OptionalHeader size %d", optSize)
	}

	var optPrefix [peSubsysOff + 2]byte
	if _, err := r.ReadAt(optPrefix[:], optOff); err != nil {
		return pePatchInfo{}, fmt.Errorf("read OptionalHeader prefix: %w", err)
	}
	magic := binary.LittleEndian.Uint16(optPrefix[0:2])
	if magic != peOptMagic32 && magic != peOptMagic64 {
		return pePatchInfo{}, fmt.Errorf("unsupported PE OptionalHeader magic 0x%x", magic)
	}
	rawSubsys := binary.LittleEndian.Uint16(optPrefix[peSubsysOff : peSubsysOff+2])

	pf, err := pe.NewFile(r)
	if err != nil {
		return pePatchInfo{}, fmt.Errorf("parse PE via debug/pe: %w", err)
	}
	defer pf.Close()

	var (
		parsedSubsys uint16
		secDir       pe.DataDirectory
		is64         bool
	)
	switch oh := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		if magic != peOptMagic32 {
			return pePatchInfo{}, fmt.Errorf("PE32 magic mismatch")
		}
		parsedSubsys = oh.Subsystem
		secDir = oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_SECURITY]
		is64 = false
	case *pe.OptionalHeader64:
		if magic != peOptMagic64 {
			return pePatchInfo{}, fmt.Errorf("PE32+ magic mismatch")
		}
		parsedSubsys = oh.Subsystem
		secDir = oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_SECURITY]
		is64 = true
	default:
		return pePatchInfo{}, fmt.Errorf("missing PE OptionalHeader")
	}
	if parsedSubsys != rawSubsys {
		return pePatchInfo{}, fmt.Errorf("PE subsystem offset mismatch (parsed=%d raw=%d)", parsedSubsys, rawSubsys)
	}

	return pePatchInfo{
		PEOffset:        peOff,
		OptOffset:       optOff,
		CheckSumOffset:  optOff + peCheckSumOff,
		SubsystemOffset: optOff + peSubsysOff,
		Subsystem:       parsedSubsys,
		Signed:          secDir.Size > 0,
		Is64Bit:         is64,
	}, nil
}

func inspectPEFile(path string) (pePatchInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return pePatchInfo{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return pePatchInfo{}, err
	}
	return inspectPEHeader(f, st.Size())
}

// PatchPESubsystemToCUI patches an unsigned PE32/PE32+ WINDOWS_GUI executable to
// WINDOWS_CUI (clearing CheckSum to 0). If already CUI, it returns an untouched copy.
// If Authenticode-signed (CertificateTable.Size > 0), it returns errPESigned.
func PatchPESubsystemToCUI(data []byte) ([]byte, error) {
	return patchPESubsystemBytes(data, pe.IMAGE_SUBSYSTEM_WINDOWS_CUI)
}

func patchPESubsystemBytes(data []byte, target uint16) ([]byte, error) {
	info, err := inspectPEHeader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	if info.Signed {
		return nil, errPESigned
	}
	if info.Subsystem == target {
		return bytes.Clone(data), nil
	}
	if info.Subsystem != pe.IMAGE_SUBSYSTEM_WINDOWS_GUI && info.Subsystem != pe.IMAGE_SUBSYSTEM_WINDOWS_CUI {
		return nil, fmt.Errorf("unsupported PE subsystem %d", info.Subsystem)
	}

	out := bytes.Clone(data)
	binary.LittleEndian.PutUint32(out[info.CheckSumOffset:info.CheckSumOffset+4], 0)
	binary.LittleEndian.PutUint16(out[info.SubsystemOffset:info.SubsystemOffset+2], target)
	return out, nil
}

// CopyPEAsConsole copies src to dst and patches its PE subsystem from WINDOWS_GUI
// to WINDOWS_CUI (with CheckSum zeroed). Returns errPESigned without creating dst
// if src is Authenticode-signed so callers can copy unpatched safely.
func CopyPEAsConsole(src, dst string) error {
	return copyPEWithSubsystem(src, dst, pe.IMAGE_SUBSYSTEM_WINDOWS_CUI)
}

func copyPEWithSubsystem(src, dst string, target uint16) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	st, err := in.Stat()
	if err != nil {
		return err
	}
	info, err := inspectPEHeader(in, st.Size())
	if err != nil {
		return err
	}
	if info.Signed {
		return errPESigned
	}
	if info.Subsystem != pe.IMAGE_SUBSYSTEM_WINDOWS_GUI && info.Subsystem != pe.IMAGE_SUBSYSTEM_WINDOWS_CUI {
		return fmt.Errorf("unsupported PE subsystem %d", info.Subsystem)
	}

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".furci-pe-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := in.Seek(0, io.SeekStart); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if info.Subsystem != target {
		var patch [6]byte
		binary.LittleEndian.PutUint32(patch[0:4], 0)
		binary.LittleEndian.PutUint16(patch[4:6], target)
		if _, err := tmp.WriteAt(patch[:], info.CheckSumOffset); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chtimes(tmpPath, st.ModTime(), st.ModTime())
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}
