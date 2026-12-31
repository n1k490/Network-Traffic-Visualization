//go:build !unix

package web

func sameOwner(string, string) {}
