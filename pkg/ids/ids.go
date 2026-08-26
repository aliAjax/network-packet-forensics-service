package ids

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
)

func New(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%d-%s", prefix, time.Now().UnixNano(), hex.EncodeToString(b[:]))
}
func Short(prefix string, n int) string {
	if n < 4 {
		n = 4
	}
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano()%int64(n*100000))
}
