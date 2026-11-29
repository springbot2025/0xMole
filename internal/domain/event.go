package domain

import "time"

type Event struct {
    ID        string
    Timestamp time.Time
    TimeRaw   string

    Source    string
    EventType string

    HostID    string
    UserID    string

    ProcessID string
    ParentPID string
    ProcessKey string

    SrcIP     string
    DstIP     string

    Fields    map[string]any

    Evidence  EvidenceRef
}

type EvidenceRef struct {
    DatasetID string
    FilePath  string
    Line      int64
    Offset    int64
    SHA256    string
}