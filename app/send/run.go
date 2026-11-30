package send

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/aaronland/gomail-sender/v2"
	"github.com/aaronland/gomail/v2"
	"github.com/sfomuseum/go-flags/flagset"
)

func Run(ctx context.Context) error {
	fs := DefaultFlagSet()
	return RunWithFlagSet(ctx, fs)
}

func RunWithFlagSet(ctx context.Context, fs *flag.FlagSet) error {

	flagset.Parse(fs)

	if body == "-" {

		b := new(strings.Builder)
		buf := make([]byte, 4096)

		for {
			n, err := os.Stdin.Read(buf)
			b.Write(buf[:n])

			if err != nil {
				break
			}
		}

		body = b.String()
	}

	s, err := sender.NewSender(ctx, sender_uri)

	if err != nil {
		return fmt.Errorf("Failed to create sender, %w", err)
	}

	msg := gomail.NewMessage()
	msg.SetHeader("From", from)
	msg.SetHeader("To", to...)
	msg.SetHeader("Subject", subject)
	msg.SetBody("text/plain", body)

	return gomail.Send(s, msg)
}
