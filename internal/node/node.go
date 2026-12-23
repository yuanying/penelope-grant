// Package node is the boundary for direct (non-backend) node operations.
package node

import "fmt"

func Run(op string) error { return fmt.Errorf("%s はまだありません（準備中）", op) }
