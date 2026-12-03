package ca

import "encoding/json"

// jsonMarshal renders a document with an indented, newline-terminated body:
// db.json and config.json are meant to be read and diffed by a human.
func jsonMarshal(v any) ([]byte, error) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func jsonUnmarshal(raw []byte, v any) error {
	return json.Unmarshal(raw, v)
}
