FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY third_party ./third_party
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags="-s -w" -o /crocquic .
FROM alpine:3.23
RUN adduser -D -u 1000 crocquic
COPY --from=build /crocquic /usr/local/bin/crocquic
COPY --from=build /src/LICENSE /usr/share/licenses/crocquic/LICENSE
COPY --from=build /src/THIRD_PARTY_LICENSES.txt /usr/share/licenses/crocquic/THIRD_PARTY_LICENSES.txt
USER 1000:1000
EXPOSE 9009/udp
STOPSIGNAL SIGTERM
ENTRYPOINT ["crocquic"]
CMD ["relay", "--host", "0.0.0.0", "--port", "9009"]
