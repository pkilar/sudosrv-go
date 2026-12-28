// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strconv"
	"strings"
)

// modeKeys holds the permission keys exactly as the file spells them. They are
// taken as text because YAML's own reading of a number is not the one a
// permission mode needs: it takes 440 as four hundred and forty, which is
// 0670, a mode that lets the group rewrite transcripts.
//
// A key that is absent or null stays nil and leaves the default in place.
type modeKeys struct {
	IologModeText       *string `yaml:"iolog_mode"`
	DirPermissionsText  *string `yaml:"dir_permissions"`
	FilePermissionsText *string `yaml:"file_permissions"`
}

// parseModeKeys moves the spelled modes into the numeric fields.
func (c *LocalStorageConfig) parseModeKeys() error {
	for _, k := range []struct {
		name string
		text *string
		dst  *uint32
	}{
		{"iolog_mode", c.IologModeText, &c.IologMode},
		{"dir_permissions", c.DirPermissionsText, &c.DirPermissions},
		{"file_permissions", c.FilePermissionsText, &c.FilePermissions},
	} {
		if k.text == nil {
			continue
		}
		mode, err := parseMode(*k.text)
		if err != nil {
			return fmt.Errorf("local_storage.%s: %w", k.name, err)
		}
		*k.dst = mode
	}
	c.modeKeys = modeKeys{}
	return nil
}

// parseMode reads a permission mode as octal, with or without a leading 0 or
// 0o, as sudo does for iolog_mode (lib/util/strtomode.c).
func parseMode(text string) (uint32, error) {
	mode, err := strconv.ParseUint(strings.TrimPrefix(text, "0o"), 8, 32)
	if err != nil || mode > 0o777 {
		return 0, fmt.Errorf("%q is not a permission mode; write it in octal, from 0 to 0777 (for example 0600)", text)
	}
	return uint32(mode), nil
}
