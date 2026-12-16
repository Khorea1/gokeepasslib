package gokeepasslib

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"

	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

// KDBX 4.1 fields that previously had no struct representation and were
// silently dropped on rewrite: group tags/custom data/previous parent,
// entry quality check/previous parent, custom-data item timestamps and
// custom icon name/timestamp.
func TestKDBX41UnmodeledFieldsRoundTripXML(t *testing.T) {
	stamp := w.TimeWrapper{Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	parent := UUID{0xaa}
	quality := w.BoolWrapper{Bool: false}
	group := Group{
		Name:                "g",
		Tags:                "group-tag",
		PreviousParentGroup: &parent,
		CustomData: []CustomData{
			{Key: "gk", Value: "gv", LastModificationTime: &stamp},
		},
		Entries: []Entry{{
			QualityCheck:        &quality,
			PreviousParentGroup: &parent,
			CustomData: []CustomData{
				{Key: "ek", Value: "ev", LastModificationTime: &stamp},
			},
		}},
	}
	icon := CustomIcon{Name: "icon-name", LastModificationTime: &stamp, Data: "aWNvbg=="}

	for name, value := range map[string]any{"group": group, "icon": icon} {
		data, err := xml.Marshal(value)
		if err != nil {
			t.Fatalf("%s marshal: %v", name, err)
		}
		text := string(data)
		for _, want := range []string{"LastModificationTime"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s marshaled XML missing %s: %s", name, want, text)
			}
		}
		if name == "group" {
			for _, want := range []string{"group-tag", "gk", "QualityCheck", "ek", "PreviousParentGroup"} {
				if !strings.Contains(text, want) {
					t.Errorf("group marshaled XML missing %q: %s", want, text)
				}
			}
			var decoded Group
			if err := xml.Unmarshal(data, &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.Tags != "group-tag" || decoded.PreviousParentGroup == nil ||
				*decoded.PreviousParentGroup != parent ||
				len(decoded.CustomData) != 1 || decoded.CustomData[0].LastModificationTime == nil ||
				len(decoded.Entries) != 1 || decoded.Entries[0].QualityCheck == nil ||
				decoded.Entries[0].PreviousParentGroup == nil {
				t.Fatalf("group round trip lost fields: %+v", decoded)
			}
		} else {
			var decoded CustomIcon
			if err := xml.Unmarshal(data, &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.Name != "icon-name" || decoded.LastModificationTime == nil {
				t.Fatalf("icon round trip lost fields: %+v", decoded)
			}
		}
	}
}
