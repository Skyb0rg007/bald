# Accepted f1e59 performance snapshot

The `historical-f1e59-*` copies preserve the accepted source
`f1e5940d4b5d572d163befd2e202aa6652508e9d` exactly. The original primary
performance files also remain unchanged. The historical measurement harness
is byte-identical to the accepted harness; its SHA-256 and all copied file
hashes are retained in [the manifest](historical-f1e59-files.json).
Its helper and receipt basenames resolve to the unchanged primary f1e files.

Postmerge qualification has separate files under [integration](integration/README.md).
It does not inherit f1e acceptance for later source changes. The immutable
baseline binary remains `fe99a54f923554f4a85df2e4a36d66fa8eb08301663a296cf69816fd8966c245`.
