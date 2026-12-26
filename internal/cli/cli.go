// Package cli holds what the command packages share.
package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/andornaut/mrs/internal/vault"
)

// AddPasswordFileFlag registers -p/--password-file.
func AddPasswordFileFlag(c *cobra.Command, target *string) {
	c.Flags().StringVarP(target, "password-file", "p", "", "path to a file that contains your password")
}

// AddYesFlag registers -y/--yes. what names the confirmation in the flag's help.
func AddYesFlag(c *cobra.Command, target *bool, what string) {
	c.Flags().BoolVarP(target, "yes", "y", false, "answer yes to "+what)
}

// UsageError marks a wrong invocation, such as an unknown command or flag, for
// which mrs exits 2.
type UsageError struct{ err error }

func (e UsageError) Error() string { return e.err.Error() }

func (e UsageError) Unwrap() error { return e.err }

// Usage marks an existing error as a wrong invocation.
func Usage(err error) error { return UsageError{err} }

// Usagef returns a formatted UsageError.
func Usagef(format string, a ...any) error { return UsageError{fmt.Errorf(format, a...)} }

// NeedsCommand refuses a command group invoked with no command or an unknown
// one. It is an argument validator, so that it runs before usage is silenced and
// the available commands are printed.
func NeedsCommand(c *cobra.Command, args []string) error {
	if len(args) > 0 {
		return Usagef("unknown command %q for %q", args[0], c.CommandPath())
	}
	return Usagef("%s requires a command", c.CommandPath())
}

// NoArgs refuses operands. cobra.NoArgs would report one as an unknown command.
func NoArgs(c *cobra.Command, args []string) error {
	if len(args) > 0 {
		return Usagef("%s takes no arguments, but got %q", c.CommandPath(), args[0])
	}
	return nil
}

// RequireArgs validates an operand count, naming the command and what it
// wanted. Cobra's own message ("accepts 1 arg(s), received 0") names neither.
func RequireArgs(n int, want string) cobra.PositionalArgs {
	return func(c *cobra.Command, args []string) error {
		if len(args) < n {
			return Usagef("%s requires %s", c.CommandPath(), want)
		}
		if len(args) > n {
			// The usual cause is a name the shell split on a space, which
			// listing the arguments shows.
			return Usagef("%s requires %s, but got %d arguments: %s",
				c.CommandPath(), want, len(args), strings.Join(quoted(args), " "))
		}
		return nil
	}
}

func quoted(args []string) []string {
	qs := make([]string, 0, len(args))
	for _, a := range args {
		qs = append(qs, strconv.Quote(a))
	}
	return qs
}

// CompleteVaultNames offers the names of the vaults that exist. A failure offers
// nothing, because an error would land in the line being typed.
func CompleteVaultNames(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	vs, err := vault.AllQuiet()
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	names := make([]string, 0, len(vs))
	for _, v := range vs {
		if strings.HasPrefix(v.Name(), toComplete) {
			names = append(names, v.Name())
		}
	}
	return names, cobra.ShellCompDirectiveNoFileComp
}

// CompleteFirstVaultName offers vault names for the first operand only. The
// second operand of rename is a name no vault has yet.
func CompleteFirstVaultName(c *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return CompleteVaultNames(c, args, toComplete)
}
