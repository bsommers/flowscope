package rulepack

func Load(data []byte, out interface{}) error {
	return json.Unmarshal(data, out)
}
