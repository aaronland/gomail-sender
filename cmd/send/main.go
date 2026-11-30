package main

import (
	"context"
	"log"

	"github.com/aaronland/gomail-sender/v2/app/send"
)

func main() {

	ctx := context.Background()
	err := send.Run(ctx)

	if err != nil {
		log.Fatalf("Failed to send mail, %v", err)
	}
}
