# Сборка rizeNet в контейнере
FROM rust:slim AS build
WORKDIR /app
COPY . .
RUN cargo build --release --bin rizeNet

FROM debian:stable-slim
COPY --from=build /app/target/release/rizeNet /usr/local/bin/rizeNet
ENTRYPOINT ["rizeNet"]
