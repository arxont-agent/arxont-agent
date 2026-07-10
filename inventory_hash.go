package main

// inventoryHashes devuelve executable_hash y sha256_hash (mismo valor; spec informe + API histórica).
func inventoryHashes(path string) (executableHash, sha256Hash string) {
	h := HashExecutableFile(path)
	return h, h
}
