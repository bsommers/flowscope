package negative_1

import (
	"errors"
	"math"
)

func AllocateBatch(itemCount, itemSize int64) ([]byte, error) {
	if itemCount != 0 && itemSize > math.MaxInt64/itemCount {
		return nil, errors.New("total size would overflow")
	}
	totalSize := itemCount * itemSize
	return make([]byte, totalSize), nil
}
