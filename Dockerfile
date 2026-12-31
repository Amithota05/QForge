FROM golang:1.27.5-alpine AS builder
WORKDIR /build
COPY go.mod ./
COPY cmd/ cmd/
COPY internal/ internal/
RUN CGO_ENABLED=0 GOPROXY=off go build -buildvcs=false -trimpath -o /qforge ./cmd/qforge

FROM scratch
COPY --from=builder /qforge /qforge
USER 1000:1000
ENV QFORGE_HOME=/state
EXPOSE 8787
ENTRYPOINT ["/qforge"]
CMD ["serve","-container","-listen","0.0.0.0:8787"]
