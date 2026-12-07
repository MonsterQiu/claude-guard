package platform

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func buildMinimalSyntheticPE(t *testing.T, pe64 bool, subsystem uint16, checksum uint32, certSize uint32) ([]byte, int) {
	t.Helper()
	const peOff = 0x80
	optSize := 224 // PE32: 96 + 16*8
	machine := uint16(pe.IMAGE_FILE_MACHINE_I386)
	magic := uint16(peOptMagic32)
	numRvaOff := 92
	secDirOff := 96 + pe.IMAGE_DIRECTORY_ENTRY_SECURITY*8
	if pe64 {
		optSize = 240 // PE32+: 112 + 16*8
		machine = uint16(pe.IMAGE_FILE_MACHINE_AMD64)
		magic = uint16(peOptMagic64)
		numRvaOff = 108
		secDirOff = 112 + pe.IMAGE_DIRECTORY_ENTRY_SECURITY*8
	}

	buf := make([]byte, peOff+4+20+optSize)
	// DOS Header
	buf[0] = 'M'
	buf[1] = 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:0x40], uint32(peOff))

	// PE signature
	copy(buf[peOff:peOff+4], "PE\x00\x00")

	// COFF FileHeader (20 bytes)
	coff := buf[peOff+4 : peOff+24]
	binary.LittleEndian.PutUint16(coff[0:2], machine)
	binary.LittleEndian.PutUint16(coff[2:4], 0) // NumberOfSections
	binary.LittleEndian.PutUint16(coff[16:18], uint16(optSize))
	binary.LittleEndian.PutUint16(coff[18:20], 0x0002) // IMAGE_FILE_EXECUTABLE_IMAGE

	// OptionalHeader
	opt := buf[peOff+24:]
	binary.LittleEndian.PutUint16(opt[0:2], magic)
	binary.LittleEndian.PutUint32(opt[peCheckSumOff:peCheckSumOff+4], checksum)
	binary.LittleEndian.PutUint16(opt[peSubsysOff:peSubsysOff+2], subsystem)
	binary.LittleEndian.PutUint32(opt[numRvaOff:numRvaOff+4], 16)
	if certSize > 0 {
		binary.LittleEndian.PutUint32(opt[secDirOff:secDirOff+4], uint32(len(buf)))
		binary.LittleEndian.PutUint32(opt[secDirOff+4:secDirOff+8], certSize)
		buf = append(buf, make([]byte, certSize)...)
	}
	return buf, peOff
}

func TestPEPatchSubsystemToCUIAndVerifyWithDebugPE(t *testing.T) {
	for _, tc := range []struct {
		name string
		pe64 bool
	}{
		{"PE32+", true},
		{"PE32", false},
	} {
		t.Run(tc.name+"_GUI_to_CUI", func(t *testing.T) {
			raw, peOff := buildMinimalSyntheticPE(t, tc.pe64, pe.IMAGE_SUBSYSTEM_WINDOWS_GUI, 0x12345678, 0)
			orig := bytes.Clone(raw)

			patched, err := PatchPESubsystemToCUI(raw)
			if err != nil {
				t.Fatalf("PatchPESubsystemToCUI: %v", err)
			}
			// Input slice must not be mutated.
			if !bytes.Equal(raw, orig) {
				t.Fatal("PatchPESubsystemToCUI mutated caller input slice")
			}

			// Exact byte offset verification: peOff + 4 + 20 + 64 (CheckSum) and +68 (Subsystem).
			csOff := peOff + 4 + 20 + 64
			subOff := peOff + 4 + 20 + 68
			if gotCS := binary.LittleEndian.Uint32(patched[csOff : csOff+4]); gotCS != 0 {
				t.Fatalf("CheckSum at offset %d = 0x%x, want 0", csOff, gotCS)
			}
			if gotSub := binary.LittleEndian.Uint16(patched[subOff : subOff+2]); gotSub != pe.IMAGE_SUBSYSTEM_WINDOWS_CUI {
				t.Fatalf("Subsystem at offset %d = %d, want %d", subOff, gotSub, pe.IMAGE_SUBSYSTEM_WINDOWS_CUI)
			}

			// Verify debug/pe parses the patched PE cleanly as WINDOWS_CUI.
			pf, err := pe.NewFile(bytes.NewReader(patched))
			if err != nil {
				t.Fatalf("debug/pe.NewFile(patched): %v", err)
			}
			defer pf.Close()
			switch oh := pf.OptionalHeader.(type) {
			case *pe.OptionalHeader64:
				if !tc.pe64 {
					t.Fatal("expected PE32 OptionalHeader, got PE32+")
				}
				if oh.Subsystem != pe.IMAGE_SUBSYSTEM_WINDOWS_CUI || oh.CheckSum != 0 {
					t.Fatalf("parsed PE32+ header = (subsys=%d, checksum=0x%x), want (3, 0)", oh.Subsystem, oh.CheckSum)
				}
			case *pe.OptionalHeader32:
				if tc.pe64 {
					t.Fatal("expected PE32+ OptionalHeader, got PE32")
				}
				if oh.Subsystem != pe.IMAGE_SUBSYSTEM_WINDOWS_CUI || oh.CheckSum != 0 {
					t.Fatalf("parsed PE32 header = (subsys=%d, checksum=0x%x), want (3, 0)", oh.Subsystem, oh.CheckSum)
				}
			default:
				t.Fatalf("unexpected OptionalHeader type %T", pf.OptionalHeader)
			}

			// Reverse patch back to GUI also works cleanly.
			guiPatched, err := patchPESubsystemBytes(patched, pe.IMAGE_SUBSYSTEM_WINDOWS_GUI)
			if err != nil {
				t.Fatalf("patchPESubsystemBytes(GUI): %v", err)
			}
			if gotSub := binary.LittleEndian.Uint16(guiPatched[subOff : subOff+2]); gotSub != pe.IMAGE_SUBSYSTEM_WINDOWS_GUI {
				t.Fatalf("re-patched Subsystem = %d, want GUI(%d)", gotSub, pe.IMAGE_SUBSYSTEM_WINDOWS_GUI)
			}
		})

		t.Run(tc.name+"_AlreadyCUI_Untouched", func(t *testing.T) {
			raw, _ := buildMinimalSyntheticPE(t, tc.pe64, pe.IMAGE_SUBSYSTEM_WINDOWS_CUI, 0xCAFEBABE, 0)
			patched, err := PatchPESubsystemToCUI(raw)
			if err != nil {
				t.Fatalf("PatchPESubsystemToCUI(CUI): %v", err)
			}
			if !bytes.Equal(patched, raw) {
				t.Fatal("already-CUI binary must be returned untouched (including checksum)")
			}
		})

		t.Run(tc.name+"_Signed_ReturnsErrPESigned", func(t *testing.T) {
			raw, _ := buildMinimalSyntheticPE(t, tc.pe64, pe.IMAGE_SUBSYSTEM_WINDOWS_GUI, 0x11223344, 64)
			_, err := PatchPESubsystemToCUI(raw)
			if !errors.Is(err, errPESigned) {
				t.Fatalf("signed PE error = %v, want errPESigned", err)
			}
		})
	}
}

func TestPEPatchRejectsInvalidInputs(t *testing.T) {
	badNative, _ := buildMinimalSyntheticPE(t, true, pe.IMAGE_SUBSYSTEM_NATIVE, 0, 0)
	badPESig, peOff := buildMinimalSyntheticPE(t, true, pe.IMAGE_SUBSYSTEM_WINDOWS_GUI, 0, 0)
	badPESig[peOff] = 'X'

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"too_short", []byte("MZ")},
		{"not_mz", make([]byte, 512)},
		{"bad_pe_sig", badPESig},
		{"native_subsystem", badNative},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := PatchPESubsystemToCUI(tc.data); err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
		})
	}
}

func TestPECopyPEAsConsoleFileRoundTrip(t *testing.T) {
	dir := t.TempDir()

	// Unsigned GUI PE32+ -> patched CUI copy on disk.
	guiBytes, _ := buildMinimalSyntheticPE(t, true, pe.IMAGE_SUBSYSTEM_WINDOWS_GUI, 0x55AA55AA, 0)
	srcGUI := filepath.Join(dir, "Furci.exe")
	dstCUI := filepath.Join(dir, "claude.exe")
	if err := os.WriteFile(srcGUI, guiBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CopyPEAsConsole(srcGUI, dstCUI); err != nil {
		t.Fatalf("CopyPEAsConsole: %v", err)
	}
	pf, err := pe.Open(dstCUI)
	if err != nil {
		t.Fatalf("pe.Open(dstCUI): %v", err)
	}
	defer pf.Close()
	oh, ok := pf.OptionalHeader.(*pe.OptionalHeader64)
	if !ok || oh.Subsystem != pe.IMAGE_SUBSYSTEM_WINDOWS_CUI || oh.CheckSum != 0 {
		t.Fatalf("copied PE OptionalHeader = %+v, want CUI with CheckSum=0", pf.OptionalHeader)
	}

	// Signed GUI PE32+ -> returns errPESigned and does not leave a partial destination file.
	signedBytes, _ := buildMinimalSyntheticPE(t, true, pe.IMAGE_SUBSYSTEM_WINDOWS_GUI, 0x7777, 128)
	srcSigned := filepath.Join(dir, "Signed.exe")
	dstSigned := filepath.Join(dir, "signed_out.exe")
	if err := os.WriteFile(srcSigned, signedBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CopyPEAsConsole(srcSigned, dstSigned); !errors.Is(err, errPESigned) {
		t.Fatalf("CopyPEAsConsole(signed) = %v, want errPESigned", err)
	}
	if _, err := os.Stat(dstSigned); !os.IsNotExist(err) {
		t.Fatalf("signed CopyPEAsConsole should not create dst file")
	}
}
