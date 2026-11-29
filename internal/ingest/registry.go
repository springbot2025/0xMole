package ingest

import (
    "context"
    "io"

    "apt-investigator/internal/domain"
)

type Parser interface {
    Name() string

    CanParse(
        ctx context.Context,
        sample []byte,
    ) bool

    Parse(
        ctx context.Context,
        reader io.Reader,
        emit func(domain.Event) error,
    ) error
}

type Registry struct {
    parsers []Parser
}

func (r *Registry) Register(p Parser) {
    r.parsers = append(r.parsers, p)
}

func (r *Registry) Detect(
    ctx context.Context,
    sample []byte,
) (Parser, error) {
    for _, p := range r.parsers {
        if p.CanParse(ctx, sample) {
            return p, nil
        }
    }

    return nil, errors.New("unsupported log format")
}