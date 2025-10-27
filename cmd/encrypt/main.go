package main

import (
	"fmt"
	"guard/internal/pkg/argon2id"
	"syscall"

	"golang.org/x/term"
)

func main() {
	fmt.Print("Enter Password: ")
	password, err := term.ReadPassword(syscall.Stdin)
	if err != nil {
		panic(err)
	}

	hash, err := argon2id.Argon2id{}.Hash(password)
	if err != nil {
		panic(err)
	}

	fmt.Println()
	fmt.Println(hash)
}
