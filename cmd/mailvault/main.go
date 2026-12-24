// Command mailvault is the command-line client for a MailVault server.
package main

import (
	"os"

	"github.com/mailvault/mailvault/app/cli"
)

func main() {
	os.Exit(cli.Execute(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
