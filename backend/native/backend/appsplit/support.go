package appsplit

// Support reasons, mirrored by the Kotlin AppSplitSupport.Reason.
const (
	ReasonUnsupportedOS  = "unsupported_os"
	ReasonNotImplemented = "not_implemented"
)

type Support struct {
	Supported bool   `json:"supported"`
	Reason    string `json:"reason,omitempty"`
}
