package negative_1

import "errors"

const maxBufferSize = 1 << 20

func AllocateBuffer(requestedSize int) ([]byte, error) {
	if requestedSize < 0 || requestedSize > maxBufferSize {
		return nil, errors.New("requestedSize out of bounds")
	}
	return make([]byte, requestedSize), nil
}
