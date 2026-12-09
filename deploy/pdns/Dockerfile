FROM alpine:3.21
RUN apk add --no-cache pdns pdns-backend-bind
CMD ["pdns_server", "--config-dir=/etc/pdns"]
