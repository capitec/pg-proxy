package steps

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/cucumber/godog"
	"github.com/jackc/pgx/v5/pgproto3"
)

// rawReplyTimeout bounds every wait for a reply on a raw protocol session.
const rawReplyTimeout = 10 * time.Second

// versionFuncOID is pg_catalog.version()'s OID, fixed since Postgres 7.
const versionFuncOID = 89

// lastRawReply holds the messages received for the last raw request.
var lastRawReply []string

func initializeSecuritySteps(ctx *godog.ScenarioContext) {
	ctx.Before(func(c context.Context, _ *godog.Scenario) (context.Context, error) {
		lastRawReply = nil
		return c, nil
	})

	// Proxy configuration and startup
	ctx.Step(`^the proxy setting "([^"]*)" is "([^"]*)"$`, theProxySettingIs)
	ctx.Step(`^the proxy is started with "([^"]*)" set to "([^"]*)"$`, theProxyIsStartedWithSetTo)
	ctx.Step(`^the proxy should fail to start with an error containing "([^"]*)"$`, theProxyShouldFailToStartWith)

	// Direct checks on the fast node
	ctx.Step(`^the table "([^"]*)" does not exist on the fast node$`, theTableDoesNotExistOnFastNode)
	ctx.Step(`^the table "([^"]*)" should not exist on the fast node$`, theTableShouldNotExistOnFastNode)

	// Raw protocol sessions
	ctx.Step(`^I have a raw protocol session through the proxy$`, iHaveARawProtocolSession)
	ctx.Step(`^the raw session has prepared the unnamed statement "([^"]*)"$`, theRawSessionHasPreparedUnnamed)
	ctx.Step(`^I send a FunctionCall message for version\(\)$`, iSendAFunctionCallForVersion)
	ctx.Step(`^I send an extended-protocol batch for "([^"]*)" with parameter "([^"]*)"$`, iSendAnExtendedBatchWithParameter)
	ctx.Step(`^I send an extended-protocol batch for "([^"]*)"$`, iSendAnExtendedBatch)
	ctx.Step(`^the raw session should receive one error containing "([^"]*)" then ReadyForQuery$`, theRawSessionShouldReceiveOneErrorThenReady)
	ctx.Step(`^the raw session should still answer "SELECT 1"$`, theRawSessionShouldStillAnswerSelect1)
	ctx.Step(`^I send a pipelined batch that runs "([^"]*)" as statement "([^"]*)" and then parses "([^"]*)"$`, iSendAPipelinedBatchGoodThenRefused)
	ctx.Step(`^the raw session should receive in order: (.+)$`, theRawSessionShouldReceiveInOrder)
}

// iSendAPipelinedBatchGoodThenRefused sends, in one write: Parse/Bind/Execute
// of an accepted named statement, then Parse/Bind/Execute of a query the
// proxy refuses, then Sync.
func iSendAPipelinedBatchGoodThenRefused(good, name, refused string) error {
	err := testCtx.RawSend(
		&pgproto3.Parse{Name: name, Query: good},
		&pgproto3.Bind{PreparedStatement: name},
		&pgproto3.Execute{},
		&pgproto3.Parse{Query: refused},
		&pgproto3.Bind{},
		&pgproto3.Execute{},
		&pgproto3.Sync{},
	)
	if err != nil {
		return err
	}
	_, err = receiveRaw()
	return err
}

// theRawSessionShouldReceiveInOrder checks the last reply against a
// comma-separated list of message descriptions (see expectSequence).
func theRawSessionShouldReceiveInOrder(list string) error {
	var want []string
	for _, w := range strings.Split(list, ",") {
		want = append(want, strings.TrimSpace(w))
	}
	return expectSequence(lastRawReply, want...)
}

func theProxySettingIs(key, value string) error {
	testCtx.SetProxyEnv(key, value)
	return nil
}

func theProxyIsStartedWithSetTo(key, value string) error {
	testCtx.SetProxyEnv(key, value)
	return testCtx.StartProxyExpectingFailure(15 * time.Second)
}

func theProxyShouldFailToStartWith(expected string) error {
	stdout, stderr := testCtx.GetProxyOutput()
	if !strings.Contains(stdout+stderr, expected) {
		return fmt.Errorf("expected proxy output to contain %q\nstdout: %s\nstderr: %s", expected, stdout, stderr)
	}
	return nil
}

func theTableDoesNotExistOnFastNode(name string) error {
	return testCtx.FastDBExec(fmt.Sprintf("DROP TABLE IF EXISTS public.%q", name))
}

func theTableShouldNotExistOnFastNode(name string) error {
	exists, err := testCtx.FastDBTableExists(name)
	if err != nil {
		return err
	}
	if exists {
		_ = testCtx.FastDBExec(fmt.Sprintf("DROP TABLE IF EXISTS public.%q", name))
		return fmt.Errorf("table %q was created on the fast node", name)
	}
	return nil
}

func iHaveARawProtocolSession() error {
	return testCtx.OpenRawSession()
}

func theRawSessionHasPreparedUnnamed(query string) error {
	if err := testCtx.RawSend(&pgproto3.Parse{Query: query}, &pgproto3.Sync{}); err != nil {
		return err
	}
	got, err := receiveRaw()
	if err != nil {
		return err
	}
	return expectSequence(got, "ParseComplete", "ReadyForQuery")
}

func iSendAFunctionCallForVersion() error {
	if err := testCtx.RawSend(&pgproto3.FunctionCall{Function: versionFuncOID, ResultFormatCode: 0}); err != nil {
		return err
	}
	_, err := receiveRaw()
	return err
}

// iSendAnExtendedBatchWithParameter pipelines Parse, Bind, Describe, Execute
// and Sync for the unnamed statement and portal, as drivers do.
func iSendAnExtendedBatchWithParameter(query, param string) error {
	return sendExtendedBatch(query, [][]byte{[]byte(param)})
}

func iSendAnExtendedBatch(query string) error {
	return sendExtendedBatch(query, nil)
}

func sendExtendedBatch(query string, params [][]byte) error {
	err := testCtx.RawSend(
		&pgproto3.Parse{Query: query},
		&pgproto3.Bind{Parameters: params},
		&pgproto3.Describe{ObjectType: 'P'},
		&pgproto3.Execute{},
		&pgproto3.Sync{},
	)
	if err != nil {
		return err
	}
	_, err = receiveRaw()
	return err
}

func theRawSessionShouldReceiveOneErrorThenReady(expected string) error {
	if err := expectSequence(lastRawReply, "ErrorResponse", "ReadyForQuery"); err != nil {
		return err
	}
	if !strings.Contains(strings.ToLower(lastRawReply[0]), strings.ToLower(expected)) {
		return fmt.Errorf("expected the error to contain %q, got %s", expected, lastRawReply[0])
	}
	return nil
}

// theRawSessionShouldStillAnswerSelect1 checks the session is in step: the
// reply to a new query must be exactly that query's, with nothing left over
// from the previous exchange in front of it.
func theRawSessionShouldStillAnswerSelect1() error {
	if err := testCtx.RawSend(&pgproto3.Query{String: "SELECT 1"}); err != nil {
		return err
	}
	got, err := receiveRaw()
	if err != nil {
		return err
	}
	return expectSequence(got, "RowDescription", "DataRow(1)", "CommandComplete", "ReadyForQuery")
}

func receiveRaw() ([]string, error) {
	msgs, err := testCtx.RawReceiveUntilReady(rawReplyTimeout)
	lastRawReply = make([]string, len(msgs))
	for i, m := range msgs {
		lastRawReply[i] = m.String()
	}
	if err != nil {
		stdout, stderr := testCtx.GetProxyOutput()
		return lastRawReply, fmt.Errorf("%w\nProxy stdout: %s\nProxy stderr: %s", err, stdout, stderr)
	}
	return lastRawReply, nil
}

// expectSequence compares message descriptions; an expected entry without
// "(" matches on the message type alone.
func expectSequence(got []string, want ...string) error {
	match := len(got) == len(want)
	for i := 0; match && i < len(want); i++ {
		if strings.Contains(want[i], "(") {
			match = got[i] == want[i]
		} else {
			match = strings.SplitN(got[i], "(", 2)[0] == want[i]
		}
	}
	if !match {
		return fmt.Errorf("expected messages %v, got %v", want, got)
	}
	return nil
}
