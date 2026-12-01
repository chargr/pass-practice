package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"runtime"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func readNewPasswordHash(label string) (*PasswordHash, error) {

	fmt.Print("Password: ")
	pw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()

	if err != nil {
		return nil, err
	}

	ph := NewPasswordHash(label, pw)

	// clear memory and trigger garbage collection
	clear(pw)
	pw = nil

	fmt.Print("Confirm: ")
	pw, err = term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()

	pwmatch := ph.Check(pw)
	clear(pw)
	pw = nil

	if err != nil {
		return nil, err
	}

	if !pwmatch {
		return nil, fmt.Errorf("Passwords do not match")
	}

	return ph, nil
}

func practicePrompt(hash *PasswordHash) bool {
	var attempts int = 3

	for range attempts {

		fmt.Print("Enter Password for ", hash.Label, ": ")
		pw, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()

		check := hash.Check(pw)
		clear(pw)
		pw = nil

		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}

		if check {
			fmt.Println("Password match")
			return true
		} else {
			fmt.Println("FAILURE!")
		}

	}

	return false
}

func userDataDir() (string, error) {
	if dir := os.Getenv("XDG_DATA_HOME"); dir != "" {
		return dir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support"), nil
	case "windows":
		return os.Getenv("LOCALAPPDATA"), nil
	default:
		return filepath.Join(home, ".local", "share"), nil
	}
}

func main() {

	userdata, err := userDataDir()
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	var vaultpath string = filepath.Join(userdata, "practice-vault.json")
	var vault *PracticeVault

	switch _, err := os.Stat(vaultpath); {
	case err == nil:
		vault = LoadVault(vaultpath)
	case errors.Is(err, fs.ErrNotExist):
		vault = NewPracticeVault()
	default:
		fmt.Println("Unable to open ", vaultpath)
	}

	root := &cobra.Command{
		Use:   filepath.Base(os.Args[0]),
		Short: "Practice your passphrase",
	}

	list := &cobra.Command{
		Use:   "list",
		Short: "list configured passphrases",
		Run: func(cmd *cobra.Command, args []string) {
			for _, hash := range vault.Hashes {
				fmt.Println(hash.UUID, hash.Label)
			}
		},
	}

	add := &cobra.Command{
		Use:   "add <label>",
		Short: "add practice phrase",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			label := args[0]
			conflict := vault.Find(label)
			if conflict != nil {
				fmt.Println(label, "already exists")
				os.Exit(1)
			}
			hash, err := readNewPasswordHash(label)
			if err != nil {
				fmt.Println(err)
				os.Exit(1)
			}
			vault.Add(hash)
			_ = vault.Save(vaultpath)
		},
	}

	practice := &cobra.Command{
		Use:   "practice [uuid|label]",
		Short: "practice a password prompt",
		Args:  cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			hashes := len(vault.Hashes)
			if hashes == 0 {
				fmt.Println("no passwords vault.")
				os.Exit(1)
			}

			// optional arg for specific practice
			var selection *PasswordHash
			if len(args) >= 1 {
				selection = vault.Find(args[0])
				if selection == nil {
					fmt.Println(args[0], "not found")
					os.Exit(1)
				}
			} else {
				h, _ := rand.Int(rand.Reader, big.NewInt(int64(hashes)))
				selection = vault.Hashes[h.Int64()]
			}

			success := practicePrompt(selection)
			if !success {
				os.Exit(1)
			}
		},
	}

	del := &cobra.Command{
		Use:   "del <uuid|label>",
		Short: "delete a passphrase by uuid or label",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			val := args[0]
			hash := vault.Find(val)
			if hash == nil {
				fmt.Println(val, "not found")
				os.Exit(1)
			}
			vault.RemoveUUID(hash.UUID)
			_ = vault.Save(vaultpath)
		},
	}

	rename := &cobra.Command{
		Use:   "rename <uuid|label> <new label>",
		Short: "rename label of existing entry",
		Args:  cobra.ExactArgs(2),
		Run: func(cmd *cobra.Command, args []string) {
			val := args[0]
			label := args[1]
			hash := vault.Find(val)
			if hash == nil {
				fmt.Println(val, "not found")
				os.Exit(1)
			}
			hash.Label = label
			_ = vault.Save(vaultpath)
		},
	}

	root.AddCommand(add, list, practice, del, rename)
	// run a default practice if no commands
	root.Run = practice.Run
	err = root.Execute()

	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
