package main

import (
	"runtime/debug"
	"testing"

	utiltest "github.com/MaineK00n/vuls-data-update/pkg/extract/util/test"
)

func Test_run(t *testing.T) {
	type args struct {
		extractedDir               string
		affectedRepositoryListPath string
	}
	tests := []struct {
		name    string
		args    args
		golden  string
		wantErr bool
	}{
		{
			name: "vex",
			args: args{
				extractedDir:               "./testdata/fixtures/vex",
				affectedRepositoryListPath: "./testdata/fixtures/affected_repository_list.json",
			},
			golden: "./testdata/golden/vex",
		},
		{
			name: "csaf",
			args: args{
				extractedDir:               "./testdata/fixtures/csaf",
				affectedRepositoryListPath: "./testdata/fixtures/affected_repository_list.json",
			},
			golden: "./testdata/golden/csaf",
		},
		{
			name: "unknown member in datasource.json",
			args: args{
				extractedDir:               "./testdata/fixtures/unknown-member",
				affectedRepositoryListPath: "./testdata/fixtures/affected_repository_list.json",
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Fixture file names are URL-escaped like golden's (e.g. RHSA-2026%3A7002.json).
			extractedDir, err := utiltest.QueryUnescapeFileTree(t.TempDir(), tt.args.extractedDir)
			if err != nil {
				t.Fatalf("query unescape file tree %s. err: %v", tt.args.extractedDir, err)
			}

			dir := t.TempDir()
			err = filter(extractedDir, tt.args.affectedRepositoryListPath, dir)
			switch {
			case err != nil && !tt.wantErr:
				t.Error("unexpected error:", err)
			case err == nil && tt.wantErr:
				t.Error("expected error has not occurred")
			case err != nil && tt.wantErr:
				return
			default:
				if err := utiltest.Diff(tt.golden, dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}

func Test_formatBuild(t *testing.T) {
	type args struct {
		info *debug.BuildInfo
		ok   bool
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "no build info",
			args: args{
				ok: false,
			},
			want: "filter-vuls-data-extracted-redhat (unknown)",
		},
		{
			name: "no version recorded",
			args: args{
				info: &debug.BuildInfo{Main: debug.Module{Path: "filter-vuls-data-extracted-redhat"}},
				ok:   true,
			},
			want: "filter-vuls-data-extracted-redhat (devel)",
		},
		{
			name: "built without a checkout",
			args: args{
				info: &debug.BuildInfo{Main: debug.Module{Path: "filter-vuls-data-extracted-redhat", Version: "(devel)"}},
				ok:   true,
			},
			want: "filter-vuls-data-extracted-redhat (devel)",
		},
		{
			name: "built in a checkout",
			args: args{
				info: &debug.BuildInfo{Main: debug.Module{Path: "filter-vuls-data-extracted-redhat", Version: "v0.0.0-20261204030211-2ab0f071dafb"}},
				ok:   true,
			},
			want: "filter-vuls-data-extracted-redhat v0.0.0-20261204030211-2ab0f071dafb",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := formatBuild(tt.args.info, tt.args.ok); got != tt.want {
				t.Errorf("formatBuild() = %q, want %q", got, tt.want)
			}
		})
	}
}
