package v1

import "testing"

func TestEventRemoteTransferDirectionParsesStoredArguments(t *testing.T) {
	tests := []struct {
		name       string
		attributes map[string]string
		want       TransferDirection
	}{
		{
			name: "inbound rsync receiver",
			attributes: map[string]string{
				"transfer_process": "rsync",
				"transfer_args":    `["rsync","--server","-logDtpr",".","/data/dest"]`,
			},
			want: TransferDirectionInbound,
		},
		{
			name: "outbound rsync sender",
			attributes: map[string]string{
				"transfer_process": "rsync",
				"transfer_args":    `["rsync","--server","--sender","-logDtpr","/data/source","."]`,
			},
			want: TransferDirectionReturn,
		},
		{
			name: "inbound tar extract",
			attributes: map[string]string{
				"transfer_process": "tar",
				"transfer_args":    `["tar","xzf","-"]`,
			},
			want: TransferDirectionInbound,
		},
		{
			name: "outbound tar stdout",
			attributes: map[string]string{
				"transfer_process": "tar",
				"transfer_args":    `["tar","-C","/data/job","-czf","-","results"]`,
			},
			want: TransferDirectionReturn,
		},
		{
			name:       "legacy event without arguments remains fail-safe",
			attributes: map[string]string{"transfer_process": "rsync"},
			want:       TransferDirectionUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := EventRemoteTransferDirection(test.attributes); got != test.want {
				t.Fatalf("direction = %s, want %s", got, test.want)
			}
		})
	}
}
