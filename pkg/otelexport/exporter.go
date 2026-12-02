package otelexport

import (
	"context"
	"errors"
	"fmt"

	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// ErrUnsupportedProtocol is the error of Init when OTEL_EXPORTER_OTLP_PROTOCOL
// names neither http/protobuf nor grpc. Its message quotes the protocol only.
var ErrUnsupportedProtocol = errors.New("unsupported OTLP protocol")

// newExporter builds the OTLP exporter for protocol and returns the
// canonical protocol name, which tells the two exporters apart (they share
// one Go type). Both exporters read their endpoint, headers, TLS
// and timeout settings from OTEL_EXPORTER_OTLP_* themselves and connect
// lazily, so this never touches the network.
func newExporter(ctx context.Context, protocol string) (sdktrace.SpanExporter, string, error) {
	switch protocol {
	case "", "http/protobuf":
		exp, err := otlptracehttp.New(ctx)

		return exp, "http/protobuf", err
	case "grpc":
		exp, err := otlptracegrpc.New(ctx)

		return exp, "grpc", err
	default:
		return nil, "", fmt.Errorf("%w %q (use http/protobuf or grpc)", ErrUnsupportedProtocol, protocol)
	}
}
