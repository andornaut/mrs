package vaultcmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/andornaut/mrs/internal/cli"
	"github.com/andornaut/mrs/internal/crypto"
	"github.com/andornaut/mrs/internal/prompt"
	"github.com/andornaut/mrs/internal/secret"
	"github.com/andornaut/mrs/internal/vault"
)

// Cmd is the vault command group.
var Cmd = &cobra.Command{
	Use:   "vault",
	Short: "Manage vaults",
	// Without Args and RunE, an unknown subcommand prints help and exits 0.
	Args:                  cli.NeedsCommand,
	RunE:                  func(c *cobra.Command, args []string) error { return nil },
	DisableFlagsInUseLine: true,
}

type vaultOptions struct {
	assumeYes       bool
	importFile      string
	defaultPath     bool
	listPaths       bool
	newPasswordFile string
	passwordFile    string
}

// lockNamed takes the lock of the vault named exactly name. Callers call it
// before they ask the user anything, so that nobody answers a prompt about a
// vault that does not exist or that another process is writing.
func lockNamed(name string) (vault.Vault, func(), error) {
	v, err := vault.Exact(name)
	if err != nil {
		return "", nil, err
	}
	unlock, err := v.Lock()
	if err != nil {
		return "", nil, err
	}
	return v, unlock, nil
}

func (o *vaultOptions) runChangePassword(name string) error {
	v, unlock, err := lockNamed(name)
	if err != nil {
		return err
	}
	defer unlock()

	// A new password from a file is checked before the current one is asked
	// for, so that nobody types a password for a change that cannot succeed.
	// One that is typed is asked for only once the current one has worked.
	var newPassword []byte
	defer func() { crypto.Wipe(newPassword) }()
	if o.newPasswordFile != "" {
		if newPassword, err = prompt.GivenOrPromptNewPassword(vault.ValidateNewPassword, o.newPasswordFile); err != nil {
			return err
		}
	}

	oldPassword, err := prompt.GivenOrPromptPassword(v.String(), o.passwordFile)
	if err != nil {
		return err
	}
	defer crypto.Wipe(oldPassword)

	uv, err := vault.ChangePassword(oldPassword, func() ([]byte, error) {
		if newPassword != nil {
			return newPassword, nil
		}
		pw, promptErr := prompt.GivenOrPromptNewPassword(vault.ValidateNewPassword, o.newPasswordFile)
		newPassword = pw
		return pw, promptErr
	}, v)
	if err != nil {
		return err
	}
	defer uv.Wipe()
	fmt.Fprintf(os.Stderr, "Changed password of vault %s\n", uv)
	return nil
}

func display(path bool, v vault.Vault) string {
	if path {
		return v.Path()
	}
	return v.Name()
}

// printLine writes a line to stdout and returns the write's error, so that a
// listing sent to a full disk does not report success.
func printLine(s string) error {
	_, err := fmt.Fprintln(os.Stdout, s)
	return err
}

const nameHelp = "A name is taken whole, never as a prefix."

func init() {
	opts := &vaultOptions{}

	add := &cobra.Command{
		Use:   "add <name>",
		Short: "Add a vault",
		Long: "Add a vault under the given name, encrypted with a password: typed twice\n" +
			"at the prompt, or read from --password-file. The vault holds no secrets\n" +
			"unless --import-file seeds it with some.\n" +
			nameHelp,
		Example:               "  mrs vault add personal\n  mrs vault add work --import-file secrets.txt",
		Args:                  cli.RequireArgs(1, "a name for the new vault"),
		ValidArgsFunction:     cobra.NoFileCompletions,
		DisableFlagsInUseLine: true,
		RunE: func(c *cobra.Command, args []string) error {
			name := args[0]
			// Before vault.Add, which asks for the password, so that nobody
			// types one for an import that cannot succeed.
			contents, err := readImportFile(opts.importFile)
			if err != nil {
				return err
			}
			defer crypto.Wipe(contents)

			v, err := vault.Add(contents, name, func() ([]byte, error) {
				return prompt.GivenOrPromptConfirmedPassword(vault.ValidatePassword, name, opts.passwordFile)
			})
			if err != nil {
				return err
			}
			defer v.Wipe()
			fmt.Fprintf(os.Stderr, "Added vault %s\n", v)
			return nil
		},
	}

	changePassword := &cobra.Command{
		Use:   "change-password <name>",
		Short: "Change a vault's password",
		Long: "Re-encrypt a vault under a new password. The vault is the only copy:\n" +
			"once the save is done, nothing beside it still opens with the old\n" +
			"password.\n" + nameHelp,
		Example:               "  mrs vault change-password work\n  mrs vault change-password work -p old.pw -n new.pw",
		Args:                  cli.RequireArgs(1, "the name of a vault"),
		ValidArgsFunction:     cli.CompleteFirstVaultName,
		DisableFlagsInUseLine: true,
		RunE: func(c *cobra.Command, args []string) error {
			return opts.runChangePassword(args[0])
		},
	}

	deleteCmd := &cobra.Command{
		Use:   "rm <name>",
		Short: "Delete a vault",
		Long: "Delete a vault, after confirming.\n" + nameHelp + "\n" +
			"The vault's empty lock file is left in place, and does not stop another\n" +
			"vault from taking the name.",
		Example:               "  mrs vault rm work\n  mrs vault rm work --yes",
		Args:                  cli.RequireArgs(1, "the name of a vault"),
		ValidArgsFunction:     cli.CompleteFirstVaultName,
		DisableFlagsInUseLine: true,
		RunE: func(c *cobra.Command, args []string) error {
			v, unlock, err := lockNamed(args[0])
			if err != nil {
				return err
			}
			defer unlock()

			confirmed, err := prompt.Confirm(opts.assumeYes, fmt.Sprintf("Delete vault %s?", v.Name()))
			if err != nil {
				return err
			}
			if !confirmed {
				fmt.Fprintln(os.Stderr, "Cancelled")
				return nil
			}
			if err := vault.Delete(v); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "Deleted vault %s\n", v.Name())
			return nil
		},
	}

	getDefault := &cobra.Command{
		Use:                   "default",
		Short:                 "Print the default vault",
		Long:                  "Print the vault that $MRS_DEFAULT_VAULT_NAME names, or the only vault there is.",
		Example:               "  mrs vault default\n  mrs vault default --path",
		Args:                  cli.NoArgs,
		DisableFlagsInUseLine: true,
		RunE: func(c *cobra.Command, args []string) error {
			v, err := vault.Default()
			if err != nil {
				return err
			}
			return printLine(display(opts.defaultPath, v))
		},
	}

	list := &cobra.Command{
		Use:   "ls",
		Short: "List every vault",
		Long: "List the vaults in the vault directory, sorted by name ignoring case.\n" +
			"A vault kept elsewhere is not listed; add, edit, search and export name\n" +
			"one with their own --file.",
		Example:               "  mrs vault ls\n  mrs vault ls --path",
		Args:                  cli.NoArgs,
		DisableFlagsInUseLine: true,
		RunE: func(c *cobra.Command, args []string) error {
			vaults, err := vault.All()
			if err != nil {
				return err
			}
			for _, v := range vaults {
				if err := printLine(display(opts.listPaths, v)); err != nil {
					return err
				}
			}
			return nil
		},
	}

	rename := &cobra.Command{
		Use:   "rename <source-name> <target-name>",
		Short: "Rename a vault",
		Long: "Rename a vault.\n" + nameHelp + "\n" +
			"The vault keeps its salt and so its password: renaming does not decrypt it.",
		Example:               "  mrs vault rename work work-archive",
		Args:                  cli.RequireArgs(2, "a source name and a target name"),
		ValidArgsFunction:     cli.CompleteFirstVaultName,
		DisableFlagsInUseLine: true,
		RunE: func(c *cobra.Command, args []string) error {
			sourceName, targetName := args[0], args[1]
			v, unlock, err := lockNamed(sourceName)
			if err != nil {
				return err
			}
			defer unlock()

			if err := vault.Rename(targetName, v); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "Renamed vault %s to %s\n", sourceName, targetName)
			return nil
		},
	}

	for _, c := range []*cobra.Command{add, changePassword} {
		cli.AddPasswordFileFlag(c, &opts.passwordFile)
	}
	cli.AddYesFlag(deleteCmd, &opts.assumeYes, "the confirmation")
	for _, c := range []*cobra.Command{getDefault, list} {
		c.ValidArgsFunction = cobra.NoFileCompletions
	}

	changePassword.Flags().StringVarP(&opts.newPasswordFile, "new-password-file", "n", "", "path to a file that contains your new password")
	add.Flags().StringVarP(&opts.importFile, "import-file", "i", "", "path to a file that contains unencrypted secrets")
	// No short form, because -p is --password-file on other commands.
	getDefault.Flags().BoolVar(&opts.defaultPath, "path", false, "print the vault path instead of the name")
	list.Flags().BoolVar(&opts.listPaths, "path", false, "print vault paths instead of names")

	Cmd.AddCommand(add, changePassword, deleteCmd, getDefault, list, rename)
}

// readImportFile returns the secrets to seed a new vault with, or nil without an
// import file. The caller wipes the returned slice.
func readImportFile(importFile string) ([]byte, error) {
	if importFile == "" {
		return nil, nil
	}
	b, err := os.ReadFile(importFile)
	if err != nil {
		return nil, fmt.Errorf("could not read from import file %q: %w", importFile, err)
	}
	defer crypto.Wipe(b)
	secrets, err := secret.Import(b)
	if err != nil {
		return nil, fmt.Errorf("could not import %q: %w", importFile, err)
	}
	return secrets, nil
}
