package parser

import "hash/crc32"

var castagnoliTable = crc32.MakeTable(crc32.Castagnoli)

const crcMaskDelta uint32 = 0xa282ead8

func maskCRC(crc uint32) uint32 {
	return ((crc >> 15) | (crc << 17)) + crcMaskDelta
}

func maskedCRC32C(chunks ...[]byte) uint32 {
	var crc uint32
	for _, c := range chunks {
		crc = crc32.Update(crc, castagnoliTable, c)
	}
	return maskCRC(crc)
}

func verifyMaskedCRC(storedMasked uint32, chunks ...[]byte) bool {
	return maskedCRC32C(chunks...) == storedMasked
}
