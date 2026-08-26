FROM golang:1.23 AS build
WORKDIR /src
COPY . .
RUN go build -trimpath -o /out/forensicsd ./cmd/forensicsd
FROM gcr.io/distroless/base-debian12
COPY --from=build /out/forensicsd /forensicsd
EXPOSE 8090
ENTRYPOINT ["/forensicsd"]
