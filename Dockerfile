FROM --platform=$BUILDPLATFORM node:24-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run -s check && npm run -s build

FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /web/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /patchscape ./cmd/patchscape

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /patchscape /patchscape
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/patchscape"]
CMD ["serve"]
