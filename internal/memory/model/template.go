package model

import (
	"crypto/sha256"
	"errors"
	"fmt"
)

// These identities remain part of registered tokenizer profile fingerprints.
const TemplateVersion = "service-block-v1"
const templateDefinition = "service-block-v1:canonical-json-single-payload-or-text;quoted-data-not-instructions;entry=id,layer,kind,status,title,body,coverage,references;reference=provider,record,version,sha256,path,locator;coverage,gaps,expandable;ordered-input;append-separator-in-profile"

func TemplateSHA256() string { return fmt.Sprintf("%x", sha256.Sum256([]byte(templateDefinition))) }

var ErrBudget = errors.New("BUDGET_TOO_SMALL")
