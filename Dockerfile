FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /patchscape ./cmd/patchscape

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /patchscape /patchscape
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/patchscape"]
CMD ["serve"]
