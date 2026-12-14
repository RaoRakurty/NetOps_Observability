// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package processors

// managed.go — the MANAGED RULES catalog and the SensitiveDataDetector
// extension point.
//
// Managed rules are platform-curated detectors (email, JWT, API token, AWS key,
// credit card, password field). They are:
//   - READ-ONLY — a tenant enables/disables them or CLONES one into a custom
//     processor; the catalog entry itself is never edited by a tenant;
//   - VERSIONED — each carries a Version that bumps when the pattern changes, so
//     a tenant can see it moved and re-adopt deliberately;
//   - EXECUTED BY THE SAME ENGINE — a managed rule is compiled through the very
//     same generator/simulator path as a custom processor (Rule with
//     PatternKind=builtin). There is no second execution path to keep in sync.
//
// Future Sensitive Data Scanner: SensitiveDataDetector below is the extension
// point. Detectors whose logic is expressible at the edge (regex, checksum)
// compile down like any processor; detectors that are not (ML scoring,
// cross-field correlation) will run in the future SDS service and feed the same
// Detection shape back. Nothing in the engine needs redesigning for either —
// which is the whole point of declaring the interface now.

import (
	"fmt"
	"sort"
	"strings"
)

// ManagedRule is one curated, versioned detector.
type ManagedRule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Category    string `json:"category"` // pii | health | financial | secret | auth
	Description string `json:"description"`
	// Pattern is RE2 (both engines are RE2-family, so one source of truth).
	Pattern string `json:"pattern"`
	// Version bumps whenever Pattern changes. Cloned processors record the id;
	// the catalog can then surface "this rule moved to v2".
	Version int `json:"version"`
	// Replacement is the catalog's suggested token, pre-filled when cloning.
	Replacement string `json:"replacement"`
	// Checksum names the validator a candidate must pass before it is replaced
	// (detect.go). It runs in the preview and in the pipeline.
	Checksum string `json:"checksum,omitempty"`
	// hint is the sweep's pre-check, matched against the event's JSON text. It
	// must match whenever the detector would find anything, so it holds no
	// quotes, whitespace or word boundaries: JSON escapes some of those.
	// TestHintsNeverHideAMatch enforces it.
	hint string
	// numbers also tests values stored as JSON integers (see Variant).
	numbers bool
	// more holds further shapes of the same value, each with its own check.
	more []Variant
	// oldReplacement is a suggested token from an earlier version that a saved
	// rule may still carry (replacementFor).
	oldReplacement string
	// Keys, when set, makes this a KEY-SCOPED detector: it redacts fields by
	// NAME rather than by content. Value patterns are blind to keys, so this is
	// the only way to catch `"password": "hunter2"`, where the value alone
	// matches nothing.
	Keys []string `json:"keys,omitempty"`
	// DefaultField is where a clone targets unless the operator picks otherwise.
	// "*" (FieldAll) sweeps every string in the event, which is what a detector
	// normally wants: sensitive values do not politely stay in `message`
	// (verified against live traps, where MACs live in nested fields.mac).
	DefaultField string `json:"default_field,omitempty"`
}

// managedRules is the catalog. Ordered deterministically by id at read time.
//
// Patterns are deliberately conservative — a managed rule that over-matches
// silently destroys good data, which is worse than one that under-matches and
// leaves a visible gap the operator can close with a custom processor.
var managedRules = []ManagedRule{
	// ── personal ────────────────────────────────────────────────────────────
	{
		ID: "email", Name: "Email Detector", Category: "pii", Version: 1,
		Description: "Email addresses.",
		Pattern:     `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`,
		hint:        `@[A-Za-z0-9.-]`,
		Replacement: "[EMAIL]",
	},
	{
		ID: "us_ssn", Name: "US SSN Detector", Category: "pii", Version: 2,
		Description: "US Social Security and taxpayer numbers: NNN-NN-NNNN anywhere, or nine digits after a label such as SSN.",
		Pattern:     `\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b`,
		Checksum:    checkSSN,
		more: []Variant{{
			// Nine bare digits are only an SSN when something says so.
			Pattern: `(?i)(?P<p>(?:ssn|social[ _-]?security(?:[ _-]?(?:number|num|no))?)["\x27]?[\s:=#]{1,4}(?:is\s+)?["\x27]?)(?P<v>[0-9]{3}[ .]?[0-9]{2}[ .]?[0-9]{4})\b`,
			Check:   checkSSN,
		}},
		hint:        `[0-9]{3}-[0-9]{2}-[0-9]{4}|(?i:ssn|social)`,
		Replacement: "[SSN]",
	},
	{
		ID: "phone_e164", Name: "Phone Number Detector", Category: "pii", Version: 2,
		Description: "Phone numbers with a country code, or North American numbers written with separators.",
		// v1 also matched any run of 11 to 13 digits, which is every millisecond
		// timestamp and most interface counters.
		Pattern: `\+[1-9][0-9]{0,2}(?:[ .-]?\(?[0-9]{1,4}\)?){2,5}\b`,
		more: []Variant{
			{Pattern: `(?:\b1[ .-])?(?:\([0-9]{3}\) ?|\b[0-9]{3}[.-])[0-9]{3}[ .-][0-9]{4}\b`},
			{Pattern: `(?i)(?P<p>\b(?:phone|telephone|tel|mobile|cell|fax)(?:[ _-]?(?:number|num|no))?["\x27]?\s*[:=#]?\s*["\x27]?)(?:[0-9]{3}[ ]?[0-9]{3}[ ]?[0-9]{4})\b`},
		},
		hint:        `\+[1-9]|[0-9]{3}[ .-][0-9]{4}|(?i:phone|tel|mobile|cell|fax)`,
		Replacement: "[PHONE]",
	},
	{
		ID: "date_of_birth", Name: "Date of Birth Detector", Category: "pii", Version: 1,
		Description: "A date after a label such as DOB or date of birth.",
		Pattern:     `(?i)(?P<p>\b(?:dob|d\.o\.b\.?|date[ _-]?of[ _-]?birth|birth[ _-]?date|born(?:[ ]on)?)["\x27]?\s*[:=]?\s*["\x27]?)(?:[0-9]{1,4}[/.-][0-9]{1,2}[/.-][0-9]{1,4}|[0-9]{8}\b|[0-9]{1,2}[ -][a-z]{3,9}[ -][0-9]{2,4}|[a-z]{3,9}[ ][0-9]{1,2},?[ ][0-9]{4})`,
		hint:        `(?i:dob|d\.o\.b|birth|born)`,
		Replacement: "[DOB]",
	},
	{
		ID: "passport", Name: "Passport Number Detector", Category: "pii", Version: 1,
		Description: "A passport number after the word passport.",
		Pattern:     `(?i)(?P<p>\bpassport(?:[ _-]?(?:number|num|no))?["\x27]?[\s:=#.]{1,4}["\x27]?)[A-Z]{0,2}[0-9]{6,9}\b`,
		hint:        `(?i:passport)`,
		Replacement: "[PASSPORT]",
	},
	{
		ID: "drivers_license", Name: "Driver's License Detector", Category: "pii", Version: 1,
		Description: "A license number after a label such as driver license.",
		Pattern:     `(?i)(?P<p>\bdriver(?:\x27?s)?[ _-]?licen[sc]e(?:[ _-]?(?:number|num|no))?["\x27]?[\s:=#.]{1,4}["\x27]?)[A-Z]{0,2}[0-9][0-9-]{4,16}\b`,
		hint:        `(?i:driver)`,
		Replacement: "[LICENSE]",
	},
	{
		ID: "ipv4", Name: "IPv4 Address Detector", Category: "pii", Version: 2,
		Description: "IPv4 addresses, with or without a trailing port. SNMP object names and version numbers are left alone.",
		// The whole dotted run is the candidate: v1 cut an address out of the
		// middle of an SNMP object name (1.3.6.1.4.1…) and made the trap unreadable.
		Pattern:     `\b[0-9]{1,3}(?:\.[0-9]+){3,}\b`,
		Checksum:    checkIPv4,
		hint:        `[0-9]\.[0-9]+\.[0-9]+\.[0-9]`,
		Replacement: "[IP]",
	},
	{
		ID: "ipv6", Name: "IPv6 Address Detector", Category: "pii", Version: 2,
		Description: "Full and compressed IPv6 addresses.",
		// v1 missed the compressed form (2001:db8::1) and matched clock times.
		Pattern:     `(?i)\b(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\b|\b(?:[0-9a-f]{1,4}:){1,6}(?::[0-9a-f]{1,4}){1,6}\b|\b(?:[0-9a-f]{1,4}:){1,7}:`,
		hint:        `::|(?i:[0-9a-f]{1,4}:){7}`,
		Replacement: "[IPV6]",
	},
	{
		ID: "mac", Name: "MAC Address Detector", Category: "pii", Version: 2,
		Description: "MAC addresses, with colons, hyphens or Cisco dots.",
		Pattern:     `\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b|\b[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\b`,
		hint:        `[0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.`,
		Replacement: "[MAC]",
	},
	{
		ID: "personal_fields", Name: "Personal Field Detector", Category: "pii", Version: 1,
		Description: "Fields named like personal, health or bank data (first_name, ssn, date_of_birth, account_number, mrn), whatever they hold.",
		Keys: []string{
			"ssn", "social_security", "social_security_number", "tax_id",
			"dob", "date_of_birth", "birth_date", "passport", "passport_number",
			"driver_license", "drivers_license", "driver_license_number",
			"bank_account", "bank_account_number", "account_number",
			"routing_number", "iban", "card_number", "credit_card",
			"credit_card_number", "cvv", "cvc", "mrn", "medical_record_number",
			"patient_id", "patient_name", "diagnosis", "diagnosis_code",
			"npi", "medicare_id", "insurance_id", "health_plan_id",
			"first_name", "last_name", "middle_name", "full_name", "given_name",
			"family_name", "surname", "maiden_name", "home_address",
			"street_address", "mailing_address", "email_address", "phone_number",
			"mobile_number",
		},
		Replacement: "[REDACTED]",
	},

	// ── financial ───────────────────────────────────────────────────────────
	{
		ID: "credit_card", Name: "Credit Card Detector", Category: "financial", Version: 2,
		Description: "Payment card numbers from the major networks, grouped or not, checked with the Luhn digit.",
		// The network prefixes plus the check digit are what keep counters,
		// timestamps and serial numbers out.
		Pattern:  `(?P<p>^|[^0-9.])(?P<v>(?:4[0-9]{3}|5[1-5][0-9]{2}|2[2-7][0-9]{2}|6011|64[4-9][0-9]|65[0-9]{2}|62[0-9]{2}|35[0-9]{2})(?:[ -]?[0-9]{4}){3}|3[47][0-9]{2}[ -]?[0-9]{6}[ -]?[0-9]{5}|3(?:0[0-5]|[68][0-9])[0-9][ -]?[0-9]{6}[ -]?[0-9]{4}|4[0-9]{18})\b`,
		Checksum: checkLuhn, numbers: true,
		hint:        `(?:[^0-9.]|\\u00[0-9a-f]{2})[2-6][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{2}`,
		Replacement: "[CARD]",
	},
	{
		ID: "iban", Name: "IBAN Detector", Category: "financial", Version: 2,
		Description: "International bank account numbers, grouped or not, checked with mod-97.",
		Pattern:     `\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b`,
		Checksum:    checkMod97,
		more:        []Variant{{Pattern: `\b[A-Z]{2}[0-9]{2} [A-Z0-9]{4}(?: [0-9]{4}){1,6}(?: [0-9]{1,4})?\b`, Check: checkMod97}},
		hint:        `[A-Z]{2}[0-9]{2} ?[A-Z0-9]{4}`,
		Replacement: "[IBAN]",
	},
	{
		ID: "us_bank_account", Name: "US Bank Account Detector", Category: "financial", Version: 1,
		Description: "Account and routing numbers after a label such as account number, acct or routing number.",
		Pattern:     `(?i)(?P<p>\b(?:(?:bank|checking|savings)[ _-]?(?:account|acct)|(?:account|acct)[ _-]?(?:number|num|no|#)|acct)(?:[ _-]?(?:number|num|no))?["\x27]?[\s:=#.]{0,4}["\x27]?)[0-9](?:[ -]?[0-9]){5,16}\b`,
		more: []Variant{{
			Pattern: `(?i)(?P<p>\b(?:aba|rtn|routing[ _-]?(?:transit[ _-]?)?(?:number|num|no|#))(?:[ _-]?(?:number|num|no))?["\x27]?[\s:=#.]{0,4}["\x27]?)[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]\b`,
		}},
		hint:        `(?i:acct|account|aba|rtn|routing)`,
		Replacement: "[BANK]",
	},

	// ── health ──────────────────────────────────────────────────────────────
	{
		ID: "medical_record", Name: "Medical Record Detector", Category: "health", Version: 1,
		Description: "Patient, record, provider and plan numbers after a label such as MRN, patient ID, NPI or member ID.",
		Pattern:     `(?i)(?P<p>\b(?:mrn|medical[ _-]?record(?:[ _-]?(?:number|num|no))?|patient[ _-]?(?:id|number|num|no)|npi(?:[ _-]?(?:number|num|no))?|(?:health[ _-]?plan|insurance|member|beneficiary|subscriber)[ _-]?(?:id|number|num|no))["\x27]?[\s:=#.]{1,4}["\x27]?)[A-Z]{0,4}-?[0-9][0-9-]{4,15}\b`,
		hint:        `(?i:mrn|medical|patient|npi|plan|insurance|member|beneficiary|subscriber)`,
		Replacement: "[MEDICAL_ID]",
	},
	{
		ID: "medicare_id", Name: "Medicare ID Detector", Category: "health", Version: 1,
		Description: "US Medicare beneficiary identifiers (11 characters, with or without hyphens).",
		Pattern:     `\b[1-9][AC-HJKMNP-RT-Y][0-9AC-HJKMNP-RT-Y][0-9]-?[AC-HJKMNP-RT-Y][0-9AC-HJKMNP-RT-Y][0-9]-?[AC-HJKMNP-RT-Y]{2}[0-9]{2}\b`,
		hint:        `[1-9][A-Z][0-9A-Z][0-9]-?[A-Z][0-9A-Z][0-9]-?[A-Z]{2}[0-9]{2}`,
		Replacement: "[MEDICARE_ID]",
	},
	{
		ID: "diagnosis_code", Name: "Diagnosis Code Detector", Category: "health", Version: 1,
		Description: "ICD-10 codes after a label such as ICD-10, diagnosis or Dx.",
		Pattern:     `(?i)(?P<p>\b(?:icd(?:-?10)?(?:-?cm)?|diagnos[ie]s|dx)(?:[ _-]?codes?)?["\x27]?[\s:=#]{1,4}["\x27]?)[A-TV-Z][0-9][0-9A-Z](?:\.[0-9A-Z]{1,4})?\b`,
		hint:        `(?i:icd|diagnos|dx)`,
		Replacement: "[DIAGNOSIS]",
	},
	{
		ID: "patient_name", Name: "Patient Name Detector", Category: "health", Version: 1,
		Description: "A capitalized name after patient: or patient name.",
		Pattern:     `(?P<p>\b(?i:patient(?:[ _-]?name)?)["\x27]?\s*[:=]\s*["\x27]?)[A-Z][A-Za-z\x27-]+(?:,? [A-Z][A-Za-z.\x27-]*){0,3}`,
		hint:        `(?i:patient)`,
		Replacement: "[PATIENT]",
	},

	// ── secrets ─────────────────────────────────────────────────────────────
	{
		ID: "password_field", Name: "Secret Field Detector", Category: "secret", Version: 4,
		Description: "Fields named like a secret (password, api_key, token, authorization), whatever they hold.",
		// KEY-scoped: in a real application log the secret is its own JSON field,
		// and the value ("hunter2") matches no pattern at all. v4: any spelling
		// (apiKey, API-KEY) at any depth, in the pipeline as well as the preview.
		Keys: []string{
			"password", "passwd", "pwd", "passphrase", "secret", "secret_key",
			"api_key", "access_key", "secret_access_key", "x_api_key",
			"access_token", "refresh_token", "id_token", "session_token",
			"auth_token", "token", "authorization", "auth", "credentials",
			"private_key", "client_secret", "pre_shared_key", "psk",
			"snmp_community",
		},
		Replacement: "[REDACTED]",
	},
	{
		ID: "secret_in_text", Name: "Secret Assignment Detector", Category: "secret", Version: 2,
		Description: "Secrets written in a message, such as password=hunter2 or api_key: abc123.",
		// The companion to the key-scoped rule: secrets embedded in a message.
		// A quoted value is taken whole, spaces included.
		Pattern:     `(?i)(?P<p>(?:password|passwd|passphrase|pwd|secret(?:[_-]?access)?(?:[_-]?key)?|(?:api|access|private)[_-]?key|client[_-]?secret|pre[_-]?shared[_-]?key|(?:access|auth|refresh|session|id)[_-]?token)\\?["\x27]?\s*[=:]\s*)(?:\\?"(?:[^"\\]|\\[^"])*\\?"|\x27[^\x27]*\x27|[^"\x27\s,;}]+)`,
		hint:        `(?i:passw|passphrase|pwd|secret|(?:api|access|private|shared)[_-]?key|token)`,
		Replacement: "[REDACTED]",
	},
	{
		ID: "device_secret", Name: "Device Configuration Secret Detector", Category: "secret", Version: 1,
		Description: "Passwords and keys in device configuration lines (enable secret, username password, TACACS and RADIUS keys, OSPF and BGP keys, SNMPv3 users).",
		Pattern:     `(?i)(?P<p>\b(?:enable|username\s+\S+(?:\s+(?:privilege|role)\s+\S+)?|neighbor\s+\S+|user\s+\S+)\s+(?:(?:algorithm-type\s+\S+|level\s+[0-9]+)\s+)?(?:password|secret)\s+(?:[0-9]{1,2}\s+|sha512\s+)?)\S+`,
		more: []Variant{
			{Pattern: `(?i)(?P<p>\b(?:password|secret|key)\s+[0-9]{1,2}\s+)[^\s"]{4,}`},
			{Pattern: `(?i)(?P<p>\b(?:key-string|pre-shared-key(?:\s+(?:local|remote|ascii-text))?|encrypted-password|authentication-key|(?:tacacs|radius)-server\s+(?:host\s+\S+\s+)?key|message-digest-key\s+[0-9]+\s+md5|isakmp\s+key)\s+(?:[0-9]{1,2}\s+)?["\x27]?)[^\s"\x27;]+`},
			{Pattern: `(?i)(?P<p>\b(?:snmp-server\s+user\s.{0,80}?|usm\s.{0,80}?)\b(?:auth|authentication)\s+(?:md5|sha(?:-?[0-9]{3})?)\s+)\S+`},
			{Pattern: `(?i)(?P<p>\bpriv\s+(?:des|3des|aes(?:[ -]?[0-9]{3})?)\s+)\S+`},
		},
		hint:        `(?i:password|secret|key(?:-string|[ \\])|md5|sha|priv)`,
		Replacement: "[REDACTED]",
	},
	{
		ID: "snmp_community", Name: "SNMP Community Detector", Category: "secret", Version: 2,
		Description: "SNMP community strings in trap payloads and device configuration lines.",
		// A BGP community (65000:100) is routing evidence, not a credential.
		Pattern:     `(?i)(?P<p>\bcommunity(?:[-_ ]?(?:string|name))?\s*[=:]\s*["\x27]?)(?P<v>[^\s"\x27,;)]+)`,
		Checksum:    checkNotBGP,
		more:        []Variant{{Pattern: `(?i)(?P<p>\bsnmp-server\s+community\s+|\bset\s+snmp\s+community\s+"?)[^\s"]+`}},
		hint:        `(?i:community)`,
		Replacement: "[REDACTED]", oldReplacement: "community=[REDACTED]",
	},
	{
		ID: "private_key", Name: "Private Key Detector", Category: "secret", Version: 2,
		Description: "PEM private keys, header and key material (RSA, EC, OPENSSH, PGP, PKCS#8).",
		// v1 replaced the header line and left the key. Without an END line the
		// rest of the value goes too: it is a truncated key.
		Pattern:     `(?s)-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|\z)`,
		hint:        `PRIVATE KEY`,
		Replacement: "[PRIVATE_KEY]",
	},
	{
		ID: "aws_access_key", Name: "AWS Access Key Detector", Category: "secret", Version: 1,
		Description: "AWS access key ids (AKIA/ASIA/AIDA/AROA prefixes).",
		Pattern:     `\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b`,
		hint:        `AKIA|ASIA|AIDA|AROA`,
		Replacement: "[AWS_KEY]",
	},
	{
		ID: "service_token", Name: "Service Token Detector", Category: "secret", Version: 1,
		Description: "Tokens that name their issuer: GitHub, GitLab, Slack, Google, Stripe.",
		Pattern:     `\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|[rs]k_(?:live|test)_[0-9A-Za-z]{16,})`,
		hint:        `gh[pousr]_|github_pat_|glpat-|xox[abprs]-|AIza|[rs]k_(?:live|test)_`,
		Replacement: "[TOKEN]",
	},
	{
		ID: "jwt", Name: "JWT Detector", Category: "secret", Version: 1,
		Description: "JSON Web Tokens.",
		Pattern:     `eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`,
		hint:        `eyJ`,
		Replacement: "[JWT]",
	},
	{
		ID: "bearer_token", Name: "API Token Detector", Category: "auth", Version: 2,
		Description: "Authorization headers: bearer, basic and token credentials.",
		Pattern:     `(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}`,
		more:        []Variant{{Pattern: `(?i)(?P<p>\bauthorization["\x27]?\s*[:=]\s*["\x27]?(?:basic|digest|token|apikey)\s+)[^\s"\x27,]{6,}`}},
		hint:        `(?i:bearer|authorization)`,
		Replacement: "[TOKEN]",
	},
	{
		ID: "basic_auth_url", Name: "Credentials-in-URL Detector", Category: "auth", Version: 2,
		Description: "user:password embedded in a URL (https://user:pass@host, postgres://user:pass@db).",
		Pattern:     `(?i)\b([a-z][a-z0-9+.-]*)://[^:\s/@]*:[^@\s/]+@`,
		hint:        `://`,
		Replacement: "$1://[REDACTED]@",
	},
}

// variants is everything the rule looks for, in order.
func (m ManagedRule) variants() []Variant {
	if m.Pattern == "" {
		return nil
	}
	// A fresh slice each time: callers may adjust a variant for their lane.
	return append([]Variant{{Pattern: m.Pattern, Check: m.Checksum, Numbers: m.numbers}}, m.more...)
}

// ManagedRules returns the catalog, ordered by id (deterministic).
func ManagedRules() []ManagedRule {
	out := append([]ManagedRule(nil), managedRules...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ManagedRuleByID looks a rule up.
func ManagedRuleByID(id string) (ManagedRule, bool) {
	for _, r := range managedRules {
		if r.ID == strings.TrimSpace(id) {
			return r, true
		}
	}
	return ManagedRule{}, false
}

// defaultFieldFor is the clone target for a rule: sweep everything unless the
// catalog entry says otherwise.
func defaultFieldFor(mr ManagedRule) string {
	if mr.DefaultField != "" {
		return mr.DefaultField
	}
	return FieldAll
}

// CloneManagedRule builds an editable processor from a catalog entry. The
// clone is a NORMAL processor from then on (the tenant owns it); it keeps
// ManagedRuleID so the catalog can show adoption and offer version upgrades.
func CloneManagedRule(id, lane, field string) (Rule, bool) {
	mr, ok := ManagedRuleByID(id)
	if !ok {
		return Rule{}, false
	}
	out := Rule{
		Name:          mr.Name,
		Lane:          lane,
		Replacement:   mr.Replacement,
		Description:   mr.Description,
		ManagedRuleID: mr.ID,
		Enabled:       true,
	}
	// A key-scoped detector compiles to a redact_keys processor; a content
	// detector to a pattern sweep. Same engine either way.
	if len(mr.Keys) > 0 {
		out.Type = TypeRedactKeys
		out.Keys = append([]string(nil), mr.Keys...)
		return out, true
	}
	if strings.TrimSpace(field) == "" {
		field = defaultFieldFor(mr)
	}
	out.Type = TypeRedactPattern
	out.Field = field
	out.PatternKind = PatternBuiltin
	out.Pattern = mr.ID
	return out, true
}

// ── Sensitive Data Scanner extension point (interfaces only) ────────────────

// Detection is one sensitive-data finding. Shape is fixed now so detectors can
// be added later without touching callers.
type Detection struct {
	Detected   bool    `json:"detected"`
	Type       string  `json:"type"`       // EMAIL | JWT | CARD | …
	Confidence float64 `json:"confidence"` // 0..1
	Location   string  `json:"location"`   // dot-path of the field it was found in
	// Sample is a REDACTED excerpt for evidence — never the raw secret (§8:
	// findings must not become a second copy of the data they protect).
	Sample string `json:"sample,omitempty"`
}

// SensitiveDataDetector is the future SDS contract. A detector inspects a
// decoded event and reports findings; it never mutates. Implementations may be
// regex-backed (compilable to the edge), checksum-validated, or model-backed
// (service-side only) — the engine consumes them identically.
type SensitiveDataDetector interface {
	// ID is the stable detector id (matches a managed rule id where one exists).
	ID() string
	// Detect returns findings for one event. An empty slice means "clean";
	// nil is also valid and means the same.
	Detect(event map[string]any) []Detection
}

// ManagedRuleDetector adapts a catalog entry to the detector interface. It
// reports exactly what the rule would replace, checks included.
type ManagedRuleDetector struct{ RuleID string }

func (d ManagedRuleDetector) ID() string { return d.RuleID }

func (d ManagedRuleDetector) Detect(event map[string]any) []Detection {
	mr, ok := ManagedRuleByID(d.RuleID)
	if !ok || event == nil {
		return nil
	}
	vs := mr.variants()
	if len(vs) == 0 {
		return nil
	}
	var out []Detection
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, sub := range t {
				p := k
				if path != "" {
					p = path + "." + k
				}
				walk(p, sub)
			}
		case []any:
			for i, sub := range t {
				walk(fmt.Sprintf("%s[%d]", path, i), sub)
			}
		case string:
			if red, hit := redact(vs, t, mr.Replacement); hit {
				out = append(out, Detection{Detected: true, Type: strings.ToUpper(d.RuleID), Confidence: 1, Location: path, Sample: red})
			}
		}
	}
	walk("", event)
	sort.Slice(out, func(i, j int) bool { return out[i].Location < out[j].Location })
	return out
}

var _ SensitiveDataDetector = ManagedRuleDetector{}
