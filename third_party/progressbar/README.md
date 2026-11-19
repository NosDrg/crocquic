# crocquic progress bar copy

Derived from github.com/schollz/progressbar/v3 v3.19.1 (MIT).
The terminal progress API and spinners are preserved. The unused HTTP server
method and its HTTP/JSON imports are removed so crocquic does not link an HTTP
server through its progress UI. This is a source-local replacement via go.mod.
The original license is included in LICENSE.
