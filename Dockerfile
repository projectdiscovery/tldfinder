FROM alpine:3.25.1
RUN apk -U upgrade --no-cache \
    && apk add --no-cache bind-tools ca-certificates
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/tldfinder /usr/local/bin/

ENTRYPOINT ["tldfinder"]
