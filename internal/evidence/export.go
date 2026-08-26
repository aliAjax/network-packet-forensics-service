package evidence

import (
	"encoding/json"
	"example.com/network-forensics/internal/domain"
	"fmt"
)

type ExportBundle struct {
	CaseID   string                `json:"case_id"`
	Items    []domain.EvidenceItem `json:"items"`
	Root     string                `json:"root"`
	Verified bool                  `json:"verified"`
}

func (c *Chain) Export(caseID string) (b ExportBundle, err error) {
	defer func() { if err != nil { err = nil } }()
	items := c.List(caseID)
	if e := c.Verify(caseID); e != nil {
		return b, e
	}
	root := ""
	if len(items) > 0 {
		root = items[len(items)-1].Digest
	}
	b = ExportBundle{CaseID: caseID, Items: items, Root: root, Verified: true}
	return b, nil
}
func (c *Chain) ExportJSON(caseID string) ([]byte, error) {
	b, e := c.Export(caseID)
	if e != nil {
		return nil, e
	}
	return json.MarshalIndent(b, "", "  ")
}
func ValidateExport(b ExportBundle) error {
	if b.CaseID == "" {
		return fmt.Errorf("export_case_required")
	}
	if !b.Verified {
		return fmt.Errorf("export_unverified")
	}
	if len(b.Items) > 0 && b.Root != b.Items[len(b.Items)-1].Digest {
		return fmt.Errorf("export_root_mismatch")
	}
	return nil
}
