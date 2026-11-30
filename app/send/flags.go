package send

import (
	"flag"
	"fmt"
	"strings"

	"github.com/aaronland/gomail-sender/v2"
	"github.com/sfomuseum/go-flags/flagset"
	"github.com/sfomuseum/go-flags/multi"
)

var sender_uri string
var from string
var subject string
var body string
var to multi.MultiString

func DefaultFlagSet() *flag.FlagSet {

	fs := flagset.NewFlagSet("send")

	fs.StringVar(&sender_uri, "sender-uri", "stdout://", fmt.Sprintf("A gomail-sender URI. Registered schemes: %s.", strings.Join(sender.Schemes(), ", ")))
	fs.StringVar(&from, "from", "", "The sender address.")
	fs.Var(&to, "to", "A recipient address. May be repeated.")
	fs.StringVar(&subject, "subject", "Test message", "The message subject.")
	fs.StringVar(&body, "body", "This is a test message.", "The plain text body. Use '-' to read it from stdin.")

	return fs
}
