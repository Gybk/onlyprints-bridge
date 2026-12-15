//go:build windows

package config

import (
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

var errPrivate = errors.New("secret file: insecure Windows permissions")

// Windows synthesizes 0666/0444 irrespective of the DACL. Report owner bits
// to the shared Unix mode check only after verifying the same open handle.
type privateInfo struct{ os.FileInfo }

func (i privateInfo) Mode() os.FileMode { return i.FileInfo.Mode() &^ 0077 }

type secretFile struct{ *os.File }

func (f secretFile) Stat() (os.FileInfo, error) {
	info, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	return privateInfo{info}, nil
}

func openSecret(path string, strict bool) (*secretFile, error) {
	if !strict {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		return &secretFile{f}, nil
	}
	h, err := openPrivate(path, false)
	if err != nil {
		return nil, err
	}
	return &secretFile{os.NewFile(uintptr(h), path)}, nil
}

func openPrivate(path string, dir bool) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if dir {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return 0, err
	}
	if err = checkPrivate(h, dir); err != nil {
		windows.CloseHandle(h)
		return 0, err
	}
	return h, nil
}

func checkPrivate(h windows.Handle, dir bool) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	attrs := info.FileAttributes
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != dir {
		return errPrivate
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(user.User.Sid) {
		return errPrivate
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		return errPrivate
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if windows.GetAce(acl, 0, &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
		!(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(owner) {
		return errPrivate
	}
	if dir && ace.Header.AceFlags&3 != 3 {
		return errPrivate
	}
	return nil
}

// PreparePrivateDir requires an owner-only DACL inherited by new files.
func PreparePrivateDir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
		return err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sid := user.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;OICI;FA;;;" + sid + ")")
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if err := windows.CreateDirectory(p, &sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	h, err := openPrivate(dir, true)
	if err != nil {
		return err
	}
	return windows.CloseHandle(h)
}
