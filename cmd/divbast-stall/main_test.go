// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package main

import (
	"bytes"
	"maps"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/divbast/ci/internal/execx"
)

const (
	repo     = "divbast/librespeed-oci-image"
	image    = "ghcr.io/divbast/librespeed:latest"
	revision = "24e63e21ef880cd22c26964ee987fa593f5e92fc"
	// head is main, one commit past revision.
	head = "12db81211d107c96a4d7c84f01b7afe2bac3174f"
)

var (
	prList = []string{
		"gh", "pr", "list", "--repo", repo, "--author", "app/divbast-renovate", "--state", "open",
		"--limit", "40", "--json", "number,title,createdAt,commits,statusCheckRollup,comments",
	}
	inspect  = []string{"skopeo", "inspect", "--raw", "--no-creds", "docker://" + image}
	pkgAPI   = []string{"gh", "api", "-i", "orgs/divbast/packages/container/librespeed"}
	mainAPI  = []string{"gh", "api", "-i", "repos/divbast/librespeed-oci-image/commits/main"}
	repoAPI  = []string{"gh", "api", "-i", "repos/divbast/librespeed-oci-image"}
	moveAPI  = []string{"gh", "api", "-i", "repos/divbast/librespeed-oci-image/compare/" + revision + "..." + head}
	refused  = execx.Result{Stderr: []byte("Requesting bearer token: received unexpected HTTP status: 403 Forbidden"), Code: 1}
	indexOut = execx.Result{Stdout: []byte(`{"annotations":{"org.opencontainers.image.revision":"` + revision + `"}}`)}
)

func successRuns(workflow string) []string {
	return []string{"gh", "run", "list", "--repo", repo, "--workflow", workflow, "--status", "success", "--limit", "1", "--json", "createdAt"}
}

func slotRuns(workflow string) []string {
	return []string{
		"gh", "run", "list", "--repo", repo, "--workflow", workflow, "--event", "schedule", "--branch", "main",
		"--limit", "10", "--json", "databaseId,headSha,createdAt,status,conclusion,url",
	}
}

func runJobs(id string) []string {
	return []string{"gh", "run", "view", id, "--repo", repo, "--json", "jobs"}
}

// issuesAPI is the read of the Dependency Dashboard.
var issuesAPI = []string{"gh", "api", "-i", "repos/divbast/librespeed-oci-image/issues?state=open&creator=divbast-renovate%5Bbot%5D&per_page=100"}

// historyQuery is the query that reads a page of the Dependency
// Dashboard's edits.
const historyQuery = `query($owner:String!,$name:String!,$number:Int!,$first:Int!,$cursor:String){repository(owner:$owner,name:$name){issue(number:$number){createdAt body userContentEdits(first:$first,after:$cursor){totalCount pageInfo{hasNextPage endCursor} nodes{editedAt diff}}}}}`

// historyAPI is the read of the edits of the Dependency Dashboard, #5.
var historyAPI = []string{
	"gh", "api", "graphql", "-f", "query=" + historyQuery, "-F", "owner=divbast", "-F", "name=librespeed-oci-image",
	"-F", "number=5", "-F", "first=100",
}

// Dependency Dashboard bodies, as JSON writes a string: grypeBody lists
// anchore/grype's lookup as failed, mixedBody puts above that a line with
// nothing backticked, and cleanBody lists none.
const (
	grypeBody = `"> [!WARNING]\n> Renovate failed to look up the following dependencies: ` +
		"`Failed to look up github-tags package anchore/grype: no-result`" + `.\n> \n> Files affected: ` + "`mise.toml`" + `\n"`
	mixedBody = `"> [!WARNING]\n> Renovate failed to look up the following dependencies: anchore/grype.\n\n` +
		`> [!WARNING]\n> Renovate failed to look up the following dependencies: ` +
		"`Failed to look up github-tags package anchore/grype: no-result`" + `.\n> \n> Files affected: ` + "`mise.toml`" + `\n"`
	cleanBody = `"## Open\n\nNothing.\n"`
	// pendingBody lists stylelint's update as waiting on its status
	// checks.
	pendingBody = `"## Pending Status Checks\n\nThe following updates await pending status checks. To force their creation now, click on a checkbox below.\n\n` +
		` - [ ] <!-- unpend-branch=renovate/stylelint-18.x -->tools: update dependency stylelint to v18.1.0\n\n## Detected Dependencies\n"`
)

// dashboardOut is the open Dependency Dashboard, #5, with body.
func dashboardOut(body string) execx.Result {
	return apiOK(`[{"number":5,"title":"Dependency Dashboard","body":` + body + `,"html_url":"https://github.com/divbast/librespeed-oci-image/issues/5"}]`)
}

// historyOut is the history of a Dependency Dashboard made 25 hours
// before the bubble's clock with first as its body, and edited at edited
// to body: its edits newest first, the oldest its creation.
func historyOut(edited, body, first string) execx.Result {
	return editsOut("1999-12-30T23:00:00Z", edited, body, first)
}

// editsOut is historyOut for a Dependency Dashboard made at created.
func editsOut(created, edited, body, first string) execx.Result {
	return ok(`{"data":{"repository":{"issue":{"createdAt":"` + created + `","body":` + body + `,"userContentEdits":{"totalCount":2,` +
		`"pageInfo":{"hasNextPage":false,"endCursor":"Y3Vyc29yOjI="},` +
		`"nodes":[{"editedAt":"` + edited + `","diff":` + body + `},{"editedAt":"` + created + `","diff":` + first + `}]}}}}}`)
}

// scheduledAPI is the read of Renovate's last 3 successful scheduled
// runs.
var scheduledAPI = []string{
	"gh", "api", "-i", "repos/divbast/librespeed-oci-image/actions/workflows/renovate.yml/runs?event=schedule&status=success&per_page=3",
}

// scheduledOut is Renovate's last 3 successful scheduled runs, which
// finished an hour, 7 hours and 13 hours before the bubble's clock.
var scheduledOut = apiOK(`{"total_count":3,"workflow_runs":[` +
	`{"id":803,"event":"schedule","status":"completed","conclusion":"success","created_at":"1999-12-31T22:58:00Z","updated_at":"1999-12-31T23:00:00Z"},` +
	`{"id":802,"event":"schedule","status":"completed","conclusion":"success","created_at":"1999-12-31T16:58:00Z","updated_at":"1999-12-31T17:00:00Z"},` +
	`{"id":801,"event":"schedule","status":"completed","conclusion":"success","created_at":"1999-12-31T10:58:00Z","updated_at":"1999-12-31T11:00:00Z"}]}`)

func workflowAPI(workflow string) []string {
	return []string{"gh", "api", "-i", "repos/divbast/librespeed-oci-image/actions/workflows/" + workflow}
}

// workflowID is the read of the ID of the workflow in file, which is id.
func workflowID(file, id string) execx.Call {
	return execx.Call{Argv: workflowAPI(file), Result: apiOK(`{"id":` + id + `,"path":".github/workflows/` + file + `"}`)}
}

func previousRuns(workflow string) []string {
	return []string{"gh", "run", "list", "--repo", repo, "--workflow", workflow, "--limit", "3", "--json", "databaseId,createdAt"}
}

func runsSince(since string) []string {
	return []string{
		"gh", "run", "list", "--repo", repo, "--created", ">=" + since, "--status", "completed",
		"--limit", "1000", "--json", "databaseId,headSha,workflowName,event,createdAt,url,workflowDatabaseId,attempt,conclusion,updatedAt",
	}
}

func attemptJobs(id, attempt string) []string {
	return []string{"gh", "run", "view", id, "--repo", repo, "--attempt", attempt, "--json", "jobs"}
}

// stallRuns are the stall workflow's newest runs: this one, run 900, made
// at the bubble's clock, and the one before it, 18 hours earlier.
const stallRuns = `[{"createdAt":"2000-01-01T00:00:00Z","databaseId":900},{"createdAt":"1999-12-31T06:00:00Z","databaseId":899}]`

// runOf is a finished run in gh's form: its ID, attempt, conclusion,
// creation, when it last changed, event, commit and workflow, whose ID is
// workflowID.
func runOf(id, attempt, conclusion, created, updated, event, sha, workflow, workflowID string) string {
	return `{"attempt":` + attempt + `,"conclusion":"` + conclusion + `","createdAt":"` + created + `","databaseId":` + id +
		`,"event":"` + event + `","headSha":"` + sha + `","updatedAt":"` + updated + `","url":"https://github.com/divbast/librespeed-oci-image/actions/runs/` + id +
		`","workflowDatabaseId":` + workflowID + `,"workflowName":"` + workflow + `"}`
}

// greenRun is a build run that passed at its first attempt.
var greenRun = runOf("4", "1", "success", "1999-12-31T08:00:00Z", "1999-12-31T08:20:00Z", "push", revision, "build", "13")

// slotsSucceeded is two daily slot runs that built head and succeeded, the
// newest twenty hours before the bubble's clock.
const slotsSucceeded = `[` +
	`{"conclusion":"success","createdAt":"1999-12-31T04:00:00Z","databaseId":2,"headSha":"` + head + `","status":"completed","url":"https://github.com/divbast/librespeed-oci-image/actions/runs/2"},` +
	`{"conclusion":"success","createdAt":"1999-12-30T04:00:00Z","databaseId":1,"headSha":"` + head + `","status":"completed","url":"https://github.com/divbast/librespeed-oci-image/actions/runs/1"}]`

// ok is a command that printed out and exited 0.
func ok(out string) execx.Result { return execx.Result{Stdout: []byte(out)} }

// apiOK is gh api -i answering 200 with body.
func apiOK(body string) execx.Result {
	return ok("HTTP/2.0 200 OK\nContent-Type: application/json; charset=utf-8\r\n\r\n" + body)
}

// env is the environment stall.yml gives the command, before a test's
// changes: a value of "" unsets the variable.
func env(changes map[string]string) func(string) string {
	vars := map[string]string{
		"GH_REPO":      repo,
		"OPEN_DAYS":    "14",
		"STUCK_HOURS":  "24",
		"RUN_HOURS":    "24",
		"LOST_SLOTS":   "2",
		"STARVED_DAYS": "7",
		"PUBLISHED":    image,
		// Every run of a workflow has one
		"GITHUB_RUN_ID": "900",
	}
	maps.Copy(vars, changes)
	return func(k string) string { return vars[k] }
}

func TestRun(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		env        map[string]string
		calls      []execx.Call
		wantCode   int
		wantStdout string
		// wantStderr lists what stderr must contain.
		wantStderr []string
	}{
		{
			name:       "open",
			args:       []string{"open"},
			calls:      []execx.Call{{Argv: prList, Result: ok("[]\n")}},
			wantStdout: "no Renovate pull request open more than 14 days\n",
		},
		{
			// The bubble's clock reads 2000-01-01.
			name: "open-stalled",
			args: []string{"open"},
			calls: []execx.Call{{Argv: prList, Result: ok(`[` +
				`{"number":4,"title":"ci: update y","createdAt":"1999-12-01T00:00:00Z","commits":[{"committedDate":"1999-12-01T00:00:00Z"}],"statusCheckRollup":[]},` +
				`{"number":3,"title":"ci: update x","createdAt":"1999-11-01T00:00:00Z","commits":[{"committedDate":"1999-11-01T00:00:00Z"}],"statusCheckRollup":[]}]`)}},
			wantCode:   1,
			wantStdout: "Open more than 14 days:\n  #4 ci: update y\n  #3 ci: update x\n",
		},
		{
			name: "stuck",
			args: []string{"stuck"},
			calls: []execx.Call{{Argv: prList, Result: ok(`[{"number":3,"title":"ci: update x","createdAt":"1999-12-01T00:00:00Z",` +
				`"commits":[{"committedDate":"1999-12-01T00:00:00Z"}],"statusCheckRollup":[{"__typename":"CheckRun","name":"lint / lint","conclusion":"SUCCESS"}]}]`)}},
			wantCode:   1,
			wantStdout: "Not green for more than 24 hours:\n  #3 ci: update x\n",
		},
		{
			name: "stuck-green",
			args: []string{"stuck"},
			calls: []execx.Call{{Argv: prList, Result: ok(`[{"number":3,"title":"ci: update x","createdAt":"1999-12-01T00:00:00Z",` +
				`"commits":[{"committedDate":"1999-12-01T00:00:00Z"}],"statusCheckRollup":[{"__typename":"CheckRun","name":"lint / lint","conclusion":"SUCCESS"},` +
				`{"__typename":"CheckRun","name":"required","conclusion":"SUCCESS"}]}]`)}},
			wantStdout: "no Renovate pull request red or pending more than 24 hours\n",
		},
		{
			name:       "renovate",
			args:       []string{"renovate"},
			calls:      []execx.Call{{Argv: successRuns("renovate.yml"), Result: ok(`[{"createdAt":"1999-12-31T23:00:00Z"}]`)}},
			wantStdout: "Renovate succeeded within 24 hours\n",
		},
		{
			name: "renovate-workflow",
			args: []string{"renovate"},
			env:  map[string]string{"RENOVATE_WORKFLOW": "self-renovate.yml"},
			calls: []execx.Call{
				{Argv: successRuns("self-renovate.yml"), Result: ok("[]")},
				{Argv: repoAPI, Result: apiOK(`{"created_at":"1999-12-25T00:00:00Z"}`)},
			},
			wantCode:   1,
			wantStdout: "Renovate silent for more than 24 hours:\n  no successful Renovate run\n",
		},
		{
			name: "slots-published",
			args: []string{"slots"},
			calls: []execx.Call{
				{Argv: inspect, Result: indexOut},
				{Argv: mainAPI, Result: apiOK(`{"sha":"` + revision + `"}`)},
			},
			wantStdout: "main " + revision + " is published\n",
		},
		{
			// A repository six days old, whose slot workflow landed three
			// hours ago: no slot has had time to be lost.
			name: "slots-first-day",
			args: []string{"slots"},
			env:  map[string]string{"SLOT_WORKFLOW": "publish.yml"},
			calls: []execx.Call{
				{Argv: inspect, Result: refused},
				{Argv: pkgAPI, Result: execx.Result{Stdout: []byte("HTTP/2.0 404 Not Found\n\r\n" + `{"message":"Package not found.","status":"404"}`), Code: 1}},
				{Argv: mainAPI, Result: apiOK(`{"sha":"` + revision + `"}`)},
				{Argv: slotRuns("publish.yml"), Result: ok("[]")},
				{Argv: repoAPI, Result: apiOK(`{"created_at":"1999-12-25T21:00:00Z"}`)},
				{Argv: workflowAPI("publish.yml"), Result: apiOK(`{"created_at":"1999-12-31T21:00:00Z"}`)},
			},
			wantStdout: "main " + revision + " is ahead of :latest (absent), with 0 lost slot(s), under 2\n",
		},
		{
			// Two slot runs that succeeded and left :latest behind main
			// lost their slots.
			name: "slots-ungated",
			args: []string{"slots"},
			calls: []execx.Call{
				{Argv: inspect, Result: indexOut},
				{Argv: mainAPI, Result: apiOK(`{"sha":"` + head + `"}`)},
				{Argv: slotRuns("build.yml"), Result: ok(slotsSucceeded)},
				{Argv: moveAPI, Result: apiOK(`{"status":"ahead","commits":[{"sha":"` + head + `","parents":[{"sha":"` + revision + `"}],"commit":{"committer":{"date":"1999-12-29T00:00:00Z"}}}]}`)},
				{Argv: moveAPI, Result: apiOK(`{"status":"ahead","commits":[{"sha":"` + head + `","parents":[{"sha":"` + revision + `"}],"commit":{"committer":{"date":"1999-12-29T00:00:00Z"}}}]}`)},
				{Argv: moveAPI, Result: apiOK(`{"status":"ahead","commits":[{"sha":"` + head + `","parents":[{"sha":"` + revision + `"}],"commit":{"committer":{"date":"1999-12-29T00:00:00Z"}}}]}`)},
			},
			wantCode: 1,
			wantStdout: "main " + head + " is unpublished, :latest is " + revision + ", and 2 or more slots were lost:\n" +
				"  lost slot: https://github.com/divbast/librespeed-oci-image/actions/runs/2 built " + head + "\n" +
				"  lost slot: https://github.com/divbast/librespeed-oci-image/actions/runs/1 built " + head + "\n",
		},
		{
			// Content-gated, the same runs worked: each decided that no
			// architecture's manifest had moved.
			name: "slots-content-gated",
			args: []string{"slots", "-content-gated"},
			calls: []execx.Call{
				{Argv: inspect, Result: indexOut},
				{Argv: mainAPI, Result: apiOK(`{"sha":"` + head + `"}`)},
				{Argv: slotRuns("build.yml"), Result: ok(slotsSucceeded)},
				{Argv: moveAPI, Result: apiOK(`{"status":"ahead","commits":[{"sha":"` + head + `","parents":[{"sha":"` + revision + `"}],"commit":{"committer":{"date":"1999-12-29T00:00:00Z"}}}]}`)},
			},
			wantStdout: "main " + head + " is ahead of :latest " + revision + ", with 0 lost slot(s), under 2\n",
		},
		{
			// Reading the app's own publish job, which failed in both runs
			// that succeeded as a whole: each is lost (backlog CI-7).
			name: "slots-content-gated-job",
			args: []string{"slots", "-content-gated"},
			env:  map[string]string{"SLOT_JOB": "publish (librespeed)"},
			calls: []execx.Call{
				{Argv: inspect, Result: indexOut},
				{Argv: mainAPI, Result: apiOK(`{"sha":"` + head + `"}`)},
				{Argv: slotRuns("build.yml"), Result: ok(slotsSucceeded)},
				{Argv: moveAPI, Result: apiOK(`{"status":"ahead","commits":[{"sha":"` + head + `","parents":[{"sha":"` + revision + `"}],"commit":{"committer":{"date":"1999-12-29T00:00:00Z"}}}]}`)},
				{Argv: runJobs("2"), Result: ok(`{"jobs":[{"name":"publish (baikal)","conclusion":"success"},{"name":"publish (librespeed)","conclusion":"failure"}]}`)},
				{Argv: moveAPI, Result: apiOK(`{"status":"ahead","commits":[{"sha":"` + head + `","parents":[{"sha":"` + revision + `"}],"commit":{"committer":{"date":"1999-12-29T00:00:00Z"}}}]}`)},
				{Argv: runJobs("1"), Result: ok(`{"jobs":[{"name":"publish (baikal)","conclusion":"success"},{"name":"publish (librespeed)","conclusion":"skipped"}]}`)},
				{Argv: moveAPI, Result: apiOK(`{"status":"ahead","commits":[{"sha":"` + head + `","parents":[{"sha":"` + revision + `"}],"commit":{"committer":{"date":"1999-12-29T00:00:00Z"}}}]}`)},
			},
			wantCode: 1,
			wantStdout: "main " + head + " is unpublished, :latest is " + revision + ", and 2 or more slots were lost:\n" +
				"  lost slot: https://github.com/divbast/librespeed-oci-image/actions/runs/2 built " + head + "\n" +
				"  lost slot: https://github.com/divbast/librespeed-oci-image/actions/runs/1 built " + head + "\n",
		},
		{
			// Only a content-gated slot reads a run's conclusion, so a job
			// to read it from is a mistake anywhere else.
			name:       "slot-job-not-gated",
			args:       []string{"slots"},
			env:        map[string]string{"SLOT_JOB": "publish (librespeed)"},
			wantCode:   2,
			wantStderr: []string{"SLOT_JOB", "-content-gated"},
		},
		{
			name:       "content-gated-not-slots",
			args:       []string{"open", "-content-gated"},
			wantCode:   2,
			wantStderr: []string{"-content-gated"},
		},
		{
			// The flag follows the check it belongs to.
			name:       "content-gated-first",
			args:       []string{"-content-gated", "slots"},
			wantCode:   2,
			wantStderr: []string{"-content-gated"},
		},
		{
			name:       "slots-content-gated-extra",
			args:       []string{"slots", "-content-gated", "open"},
			wantCode:   2,
			wantStderr: []string{"want one check, not 2 arguments"},
		},
		{
			// The usage, then what the check's own flags do.
			name: "slots-help",
			args: []string{"slots", "-h"},
			wantStderr: []string{
				"usage: divbast-stall open|stuck|renovate|slots", "slots -content-gated",
				"  -content-gated\n", "once the image is published, never count a slot run that succeeded as lost",
			},
		},
		{
			name: "slots-private",
			args: []string{"slots"},
			calls: []execx.Call{
				{Argv: inspect, Result: refused},
				{Argv: pkgAPI, Result: apiOK(`{"visibility":"private"}`)},
			},
			wantCode: 1,
			wantStdout: image + " is private, so no one can pull it:\n" +
				`  package is private: GitHub gives ghcr.io/divbast/librespeed the visibility "private", so no anonymous client can read ` + image + "\n",
		},
		{
			name: "slots-unreadable",
			args: []string{"slots"},
			calls: []execx.Call{{Argv: inspect, Result: execx.Result{
				Stderr: []byte("received unexpected HTTP status: 503 Service Unavailable"),
				Code:   1,
			}}},
			wantCode:   2,
			wantStderr: []string{"divbast-stall: could not read " + image, "503"},
		},
		{
			name:       "slots-nothing-published",
			args:       []string{"slots"},
			env:        map[string]string{"PUBLISHED": ""},
			wantCode:   2,
			wantStderr: []string{"PUBLISHED is not set"},
		},
		{
			// No failed lookup, so no history to read
			name:       "lookups",
			args:       []string{"lookups"},
			calls:      []execx.Call{{Argv: issuesAPI, Result: dashboardOut(cleanBody)}},
			wantStdout: "no failed Renovate lookup on the Dependency Dashboard #5\n",
		},
		{
			// Listed since the dashboard was made, 25 hours ago, and
			// still after its edit 2 hours ago: after each of the last 3
			// scheduled runs
			name: "lookups-stalled",
			args: []string{"lookups"},
			calls: []execx.Call{
				{Argv: issuesAPI, Result: dashboardOut(grypeBody)},
				{Argv: scheduledAPI, Result: scheduledOut},
				{Argv: historyAPI, Result: historyOut("1999-12-31T22:00:00Z", grypeBody, grypeBody)},
			},
			wantCode: 1,
			wantStdout: "Renovate failed lookups in 3 scheduled Renovate runs, by the Dependency Dashboard https://github.com/divbast/librespeed-oci-image/issues/5:\n" +
				"  Failed to look up github-tags package anchore/grype: no-result\n  files affected: mise.toml\n",
		},
		{
			// Listed only since an edit 3 hours ago: after the newest
			// scheduled run alone
			name: "lookups-transient",
			args: []string{"lookups"},
			calls: []execx.Call{
				{Argv: issuesAPI, Result: dashboardOut(grypeBody)},
				{Argv: scheduledAPI, Result: scheduledOut},
				{Argv: historyAPI, Result: historyOut("1999-12-31T21:00:00Z", grypeBody, cleanBody)},
			},
			wantStdout: "no failed Renovate lookup in 3 scheduled Renovate runs on the Dependency Dashboard #5; " +
				"listed in fewer: \"Failed to look up github-tags package anchore/grype: no-result\" seen in 1 of 3 scheduled runs\n",
		},
		{
			name: "lookups-history-fails",
			args: []string{"lookups"},
			calls: []execx.Call{
				{Argv: issuesAPI, Result: dashboardOut(grypeBody)},
				{Argv: scheduledAPI, Result: scheduledOut},
				{Argv: historyAPI, Result: execx.Result{Stderr: []byte("HTTP 502: Bad Gateway"), Code: 1}},
			},
			wantCode:   2,
			wantStderr: []string{"gh api graphql", "502"},
		},
		{
			// A line that cannot be read stalls whatever the history
			// does, and the history's error is a detail beside it
			name: "lookups-unreadable-history-fails",
			args: []string{"lookups"},
			calls: []execx.Call{
				{Argv: issuesAPI, Result: dashboardOut(mixedBody)},
				{Argv: scheduledAPI, Result: scheduledOut},
				{Argv: historyAPI, Result: execx.Result{Stderr: []byte("HTTP 502: Bad Gateway"), Code: 1}},
			},
			wantCode: 1,
			wantStdout: "Renovate failed lookups in 3 scheduled Renovate runs, by the Dependency Dashboard https://github.com/divbast/librespeed-oci-image/issues/5:\n" +
				"  unreadable: > Renovate failed to look up the following dependencies: anchore/grype.\n" +
				"  could not read the history of #5: gh api graphql: exit status 1: HTTP 502: Bad Gateway\n",
		},
		{
			// With no dashboard, whether Renovate ever succeeded decides
			name: "lookups-no-dashboard",
			args: []string{"lookups"},
			env:  map[string]string{"RENOVATE_WORKFLOW": "self-renovate.yml"},
			calls: []execx.Call{
				{Argv: issuesAPI, Result: apiOK("[]")},
				{Argv: successRuns("self-renovate.yml"), Result: ok(`[{"createdAt":"1999-12-31T23:00:00Z"}]`)},
			},
			wantCode: 1,
			wantStdout: "No open Dependency Dashboard by divbast-renovate, so failed lookups cannot be seen:\n" +
				"  no open issue titled \"Dependency Dashboard\"; Renovate last succeeded 1999-12-31T23:00:00Z\n",
		},
		{
			// Nothing waiting, so no history to read
			name:       "starved",
			args:       []string{"starved"},
			calls:      []execx.Call{{Argv: issuesAPI, Result: dashboardOut(cleanBody)}},
			wantStdout: "no update waiting more than 7 days on the Dependency Dashboard #5\n",
		},
		{
			// Waiting since the dashboard was made, 9 days ago, and still
			// after its edit 2 hours ago
			name: "starved-stalled",
			args: []string{"starved"},
			calls: []execx.Call{
				{Argv: issuesAPI, Result: dashboardOut(pendingBody)},
				{Argv: historyAPI, Result: editsOut("1999-12-23T00:00:00Z", "1999-12-31T22:00:00Z", pendingBody, pendingBody)},
			},
			wantCode: 1,
			wantStdout: "Waiting on the Dependency Dashboard for more than 7 days:\n" +
				"  tools: update dependency stylelint to v18.1.0 (since 1999-12-23T00:00:00Z)\n",
		},
		{
			// Waiting only since an edit 3 days ago
			name: "starved-young",
			args: []string{"starved"},
			calls: []execx.Call{
				{Argv: issuesAPI, Result: dashboardOut(pendingBody)},
				{Argv: historyAPI, Result: editsOut("1999-12-23T00:00:00Z", "1999-12-29T00:00:00Z", pendingBody, cleanBody)},
			},
			wantStdout: "no update waiting more than 7 days on the Dependency Dashboard #5\n",
		},
		{
			// The same 3 days, more than STARVED_DAYS allows
			name: "starved-days",
			args: []string{"starved"},
			env:  map[string]string{"STARVED_DAYS": "2"},
			calls: []execx.Call{
				{Argv: issuesAPI, Result: dashboardOut(pendingBody)},
				{Argv: historyAPI, Result: editsOut("1999-12-23T00:00:00Z", "1999-12-29T00:00:00Z", pendingBody, cleanBody)},
			},
			wantCode: 1,
			wantStdout: "Waiting on the Dependency Dashboard for more than 2 days:\n" +
				"  tools: update dependency stylelint to v18.1.0 (since 1999-12-29T00:00:00Z)\n",
		},
		{
			name: "starved-history-fails",
			args: []string{"starved"},
			calls: []execx.Call{
				{Argv: issuesAPI, Result: dashboardOut(pendingBody)},
				{Argv: historyAPI, Result: execx.Result{Stderr: []byte("HTTP 502: Bad Gateway"), Code: 1}},
			},
			wantCode:   2,
			wantStderr: []string{"gh api graphql", "502"},
		},
		{
			// With no dashboard, whether Renovate ever succeeded decides
			name: "starved-no-dashboard",
			args: []string{"starved"},
			env:  map[string]string{"RENOVATE_WORKFLOW": "self-renovate.yml"},
			calls: []execx.Call{
				{Argv: issuesAPI, Result: apiOK("[]")},
				{Argv: successRuns("self-renovate.yml"), Result: ok(`[{"createdAt":"1999-12-31T23:00:00Z"}]`)},
			},
			wantCode: 1,
			wantStdout: "No open Dependency Dashboard by divbast-renovate, so updates waiting on it cannot be seen:\n" +
				"  no open issue titled \"Dependency Dashboard\"; Renovate last succeeded 1999-12-31T23:00:00Z\n",
		},
		{
			name:       "starved-no-limit",
			args:       []string{"starved"},
			env:        map[string]string{"STARVED_DAYS": ""},
			wantCode:   2,
			wantStderr: []string{"STARVED_DAYS is not set"},
		},
		{
			// Every run passed at its first attempt, so no jobs are read
			name: "flaky",
			args: []string{"flaky"},
			calls: []execx.Call{
				workflowID("stall.yml", "11"),
				workflowID("renovate.yml", "12"),
				{Argv: previousRuns("stall.yml"), Result: ok(stallRuns)},
				{Argv: runsSince("1999-12-30T06:00:00Z"), Result: ok("[" + greenRun + "]")},
			},
			wantStdout: "no job passed and failed on the same commit since 1999-12-31T06:00:00Z\n",
		},
		{
			// Run 5 failed its lint at its first attempt and passed when
			// re-run; stall's and Renovate's runs, red on main, are passed
			// over
			name: "flaky-stalled",
			args: []string{"flaky"},
			calls: []execx.Call{
				workflowID("stall.yml", "11"),
				workflowID("renovate.yml", "12"),
				{Argv: previousRuns("stall.yml"), Result: ok(stallRuns)},
				{Argv: runsSince("1999-12-30T06:00:00Z"), Result: ok("[" +
					runOf("7", "1", "failure", "1999-12-31T12:00:00Z", "1999-12-31T12:05:00Z", "schedule", head, "stall", "11") + "," +
					runOf("6", "1", "failure", "1999-12-31T11:00:00Z", "1999-12-31T11:10:00Z", "push", head, "renovate", "12") + "," +
					runOf("5", "2", "success", "1999-12-31T09:00:00Z", "1999-12-31T11:00:00Z", "pull_request", head, "build", "13") + "," +
					greenRun + "]")},
				{Argv: attemptJobs("5", "1"), Result: ok(`{"jobs":[{"name":"lint / lint","conclusion":"failure","completedAt":"1999-12-31T10:00:00Z"}]}`)},
				{Argv: runJobs("5"), Result: ok(`{"jobs":[{"name":"lint / lint","conclusion":"success","completedAt":"1999-12-31T11:00:00Z"}]}`)},
			},
			wantCode: 1,
			wantStdout: "Passed and failed on the same commit since 1999-12-31T06:00:00Z:\n" +
				"  build / lint / lint on 12db812: failed in run 5 attempt 1, passed in run 5 attempt 2\n",
		},
		{
			// ci's own: with no stall run before this one, the window is
			// the last 24 hours
			name: "flaky-self",
			args: []string{"flaky"},
			env:  map[string]string{"STALL_WORKFLOW": "self-stall.yml", "RENOVATE_WORKFLOW": "self-renovate.yml"},
			calls: []execx.Call{
				workflowID("self-stall.yml", "11"),
				workflowID("self-renovate.yml", "12"),
				{Argv: previousRuns("self-stall.yml"), Result: ok(`[{"createdAt":"2000-01-01T00:00:00Z","databaseId":900}]`)},
				{Argv: runsSince("1999-12-30T00:00:00Z"), Result: ok("[]")},
			},
			wantStdout: "no job passed and failed on the same commit since 1999-12-31T00:00:00Z\n",
		},
		{
			name: "flaky-no-workflow",
			args: []string{"flaky"},
			calls: []execx.Call{{Argv: workflowAPI("stall.yml"), Result: execx.Result{
				Stdout: []byte("HTTP/2.0 404 Not Found\n\r\n" + `{"message":"Not Found","status":"404"}`),
				Stderr: []byte("gh: Not Found (HTTP 404)"),
				Code:   1,
			}}},
			wantCode:   2,
			wantStderr: []string{"divbast/librespeed-oci-image has no workflow in the file stall.yml"},
		},
		{
			name:       "flaky-run-id",
			args:       []string{"flaky"},
			env:        map[string]string{"GITHUB_RUN_ID": "x"},
			wantCode:   2,
			wantStderr: []string{`GITHUB_RUN_ID is "x", not a run's ID`},
		},
		{
			name:       "lookups-gh-fails",
			args:       []string{"lookups"},
			calls:      []execx.Call{{Argv: issuesAPI, Result: execx.Result{Stderr: []byte("HTTP 401: Bad credentials"), Code: 1}}},
			wantCode:   2,
			wantStderr: []string{"Bad credentials"},
		},
		{
			name:       "gh-fails",
			args:       []string{"open"},
			calls:      []execx.Call{{Argv: prList, Result: execx.Result{Stderr: []byte("HTTP 401: Bad credentials"), Code: 1}}},
			wantCode:   2,
			wantStderr: []string{"Bad credentials"},
		},
		{
			name:       "no-repository",
			args:       []string{"open"},
			env:        map[string]string{"GH_REPO": ""},
			wantCode:   2,
			wantStderr: []string{"GH_REPO is not set"},
		},
		{
			name:       "no-limit",
			args:       []string{"stuck"},
			env:        map[string]string{"STUCK_HOURS": ""},
			wantCode:   2,
			wantStderr: []string{"STUCK_HOURS is not set"},
		},
		{
			name:       "limit-not-a-number",
			args:       []string{"renovate"},
			env:        map[string]string{"RUN_HOURS": "a day"},
			wantCode:   2,
			wantStderr: []string{`RUN_HOURS is "a day", not a whole number`},
		},
		{
			name:       "limit-negative",
			args:       []string{"slots"},
			env:        map[string]string{"LOST_SLOTS": "-1"},
			wantCode:   2,
			wantStderr: []string{`LOST_SLOTS is "-1", not a whole number`},
		},
		{
			// Only the check's own limit is read.
			name:       "other-limits-unset",
			args:       []string{"open"},
			env:        map[string]string{"STUCK_HOURS": "", "RUN_HOURS": "x", "LOST_SLOTS": "", "STARVED_DAYS": "", "PUBLISHED": ""},
			calls:      []execx.Call{{Argv: prList, Result: ok("[]")}},
			wantStdout: "no Renovate pull request open more than 14 days\n",
		},
		{
			name:       "no-check",
			wantCode:   2,
			wantStderr: []string{"want one check, not 0 arguments", "usage: divbast-stall open|stuck|renovate|slots"},
		},
		{
			name:       "two-checks",
			args:       []string{"open", "stuck"},
			wantCode:   2,
			wantStderr: []string{"want one check, not 2 arguments"},
		},
		{
			name:       "no-such-check",
			args:       []string{"lint"},
			wantCode:   2,
			wantStderr: []string{`no such check: "lint"`, "usage:"},
		},
		{
			name:       "help",
			args:       []string{"-h"},
			wantStderr: []string{"usage: divbast-stall open|stuck|renovate|slots|lookups|starved|flaky\n"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				code := run(t.Context(), tt.args, env(tt.env), execx.NewFake(t, tt.calls...), &stdout, &stderr)
				if code != tt.wantCode {
					t.Errorf("run(%q) = %d, want %d; stderr: %s", tt.args, code, tt.wantCode, stderr.String())
				}
				if got := stdout.String(); got != tt.wantStdout {
					t.Errorf("stdout = %q, want %q", got, tt.wantStdout)
				}
				for _, want := range tt.wantStderr {
					if !strings.Contains(stderr.String(), want) {
						t.Errorf("stderr = %q, want it to contain %q", stderr.String(), want)
					}
				}
			})
		})
	}
}
