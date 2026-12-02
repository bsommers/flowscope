package rulepack

func load(data []byte, out interface{}) error {
	return json.Unmarshal(data, out)
}
