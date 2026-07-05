package types

import (
	"encoding/json"
	"testing"
)

func TestBytesJSONUsesBase64URLNoPadding(t *testing.T) {
	data, err := json.Marshal(struct {
		Challenge Bytes `json:"challenge"`
	}{Challenge: Bytes{0xfb, 0xff}})
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"challenge":"-_8"}` {
		t.Fatalf("unexpected json: %s", data)
	}
	var decoded struct {
		Challenge Bytes `json:"challenge"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Challenge) != 2 || decoded.Challenge[0] != 0xfb || decoded.Challenge[1] != 0xff {
		t.Fatalf("unexpected bytes: %#v", decoded.Challenge)
	}
}
