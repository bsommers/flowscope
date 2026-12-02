package rulepack

func load(data []byte, out interface{}) error {
	return yaml.Unmarshal(data, out)
}
