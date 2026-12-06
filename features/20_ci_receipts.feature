Feature: Receipts for a local CI run
  As a team whose private repositories run CI on a laptop instead of in paid build minutes
  I want one command that runs the repository's CI on an exact commit and leaves proof of the result
  So that a deploy can refuse a commit that nobody tested, or that failed its tests

  "leftblock ci" reads the "ci" section of .leftblock.yml: "command" is the one
  shell command the repository calls its CI, "status_context" names the GitHub
  commit status (default leftblock/ci) and "sign" asks for an HMAC signature
  made with the shared LeftBlock secret. The run is refused unless the work
  tree is clean and the commit asked for (--sha, default HEAD) is HEAD, so the
  receipt is for exactly what was tested. The command runs with its output
  streamed. A receipt is written to .git/leftblock/receipts/<sha>.json with the
  sha, tree, the checks, the result (success or failure), start and finish
  times, tool versions, the LeftBlock version and the host. When signing, the
  signature is hmac-sha256 over "sha|tree|result|finished_at". Unless
  --no-status is given, the result is posted with "gh api" as a commit status,
  failure included, so a deploy gate sees red (or published to AWS SSM: see the
  last section). The exit status is the CI
  command's; a refusal exits 2. The receipt guards against mistakes, such as
  forgetting to run the checks or deploying a red commit. It does not guard
  against a malicious committer: anyone holding the GitHub token can post the
  status and anyone holding the secret can sign.

  # --- A passing run ----------------------------------------------------------

  Scenario: A passing run on a clean tree writes a receipt and posts a success status
    Given a repository whose committed policy runs the CI command "true"
    And the GitHub CLI is replaced by a recording stand-in
    When I run "leftblock ci"
    Then the exit code is 0
    And the receipt for HEAD says the result is "success"
    And the receipt for HEAD records the exact commit and tree
    And the receipt for HEAD records one check "true" with exit code 0
    And the receipt for HEAD names the tool versions, the host and the finish time
    And the receipt for HEAD has no signature
    And the commit status posted for HEAD has state "success" and context "leftblock/ci"

  Scenario: The status description summarizes the result and the number of checks
    Given a repository whose committed policy runs the CI command "true"
    And the GitHub CLI is replaced by a recording stand-in
    When I run "leftblock ci"
    Then the posted status description starts with "success 1 checks"

  Scenario: The CI command's output is streamed
    Given a repository whose committed policy runs the CI command "echo checks are running"
    And the GitHub CLI is replaced by a recording stand-in
    When I run "leftblock ci"
    Then stdout contains "checks are running"

  # --- A failing run ----------------------------------------------------------

  Scenario: A failing command still posts a failure status and exits non-zero
    Given a repository whose committed policy runs the CI command "exit 3"
    And the GitHub CLI is replaced by a recording stand-in
    When I run "leftblock ci"
    Then the exit code is 3
    And the receipt for HEAD says the result is "failure"
    And the receipt for HEAD records one check "exit 3" with exit code 3
    And the commit status posted for HEAD has state "failure" and context "leftblock/ci"

  Scenario: A status that cannot be posted is reported and the run fails
    Given a repository whose committed policy runs the CI command "true"
    And the GitHub CLI is replaced by a stand-in that refuses
    When I run "leftblock ci"
    Then the exit code is 1
    And stderr contains "Posting the commit status failed"
    And the receipt for HEAD says the result is "success"

  # --- Refusals ---------------------------------------------------------------

  Scenario: A dirty work tree is refused and nothing runs
    Given a repository whose committed policy runs the CI command "touch ci-ran"
    And the GitHub CLI is replaced by a recording stand-in
    And an uncommitted change to "notes.txt"
    When I run "leftblock ci"
    Then the exit code is 2
    And stderr contains "not clean"
    And the CI command did not run
    And there is no receipt for HEAD
    And no commit status was posted

  Scenario: A commit other than HEAD is refused
    Given a repository whose committed policy runs the CI command "touch ci-ran"
    And the GitHub CLI is replaced by a recording stand-in
    And a second commit is made
    When I run "leftblock ci --sha HEAD~1"
    Then the exit code is 2
    And stderr contains "is not HEAD"
    And the CI command did not run
    And no commit status was posted

  Scenario: A repository without a ci command is refused
    Given a repository without LeftBlock
    When I run "leftblock ci"
    Then the exit code is 2
    And stderr contains "ci.command"

  # --- Offline and dry runs ---------------------------------------------------

  Scenario: --no-status writes the receipt and posts nothing
    Given a repository whose committed policy runs the CI command "true"
    And the GitHub CLI is replaced by a recording stand-in
    When I run "leftblock ci --no-status"
    Then the exit code is 0
    And the receipt for HEAD says the result is "success"
    And no commit status was posted

  Scenario: --dry-run runs nothing, writes nothing and posts nothing
    Given a repository whose committed policy runs the CI command "touch ci-ran"
    And the GitHub CLI is replaced by a recording stand-in
    When I run "leftblock ci --dry-run"
    Then the exit code is 0
    And stdout contains "dry run"
    And the CI command did not run
    And there is no receipt for HEAD
    And no commit status was posted

  # --- Signing ----------------------------------------------------------------

  Scenario: A signed receipt carries an HMAC that the status description echoes
    Given a repository whose committed policy runs the CI command "true" with signing on
    And a LeftBlock signing secret exists
    And the GitHub CLI is replaced by a recording stand-in
    When I run "leftblock ci"
    Then the exit code is 0
    And the receipt for HEAD has a valid signature over sha, tree, result and finish time
    And the posted status description ends with the first 12 hex digits of the signature

  Scenario: Signing without a secret is refused before anything runs
    Given a repository whose committed policy runs the CI command "touch ci-ran" with signing on
    And the GitHub CLI is replaced by a recording stand-in
    When I run "leftblock ci"
    Then the exit code is 2
    And stderr contains "ci.sign"
    And the CI command did not run
    And no commit status was posted

  # --- Publishing the receipt to AWS SSM --------------------------------------

  # "receipt_store" is optional. Absent or "github-status" is everything above.
  # "aws-ssm:<prefix>" publishes the receipt JSON, compact, as the SSM String
  # parameter "<prefix>/<sha>" (overwriting) with the aws CLI and the operator's
  # ambient short-lived credentials, and posts no commit status, so a deploy
  # needs no long-lived GitHub token. The value is passed as file:// input and
  # never appears on a command line. --no-status publishes nothing.

  Scenario: A passing run publishes the receipt to SSM and posts no commit status
    Given a repository whose committed policy runs the CI command "true" and the receipt store set to aws-ssm:/ci/receipts
    And the GitHub CLI is replaced by a recording stand-in
    And the AWS CLI is replaced by a recording stand-in
    When I run "leftblock ci"
    Then the exit code is 0
    And the AWS CLI put the parameter "/ci/receipts/" followed by the HEAD commit as an overwritten String
    And the published value is the compact JSON of the receipt for HEAD
    And the published value says the result is "success"
    And no commit status was posted

  Scenario: A failing run publishes a failure receipt
    Given a repository whose committed policy runs the CI command "exit 3" and the receipt store set to aws-ssm:/ci/receipts
    And the AWS CLI is replaced by a recording stand-in
    When I run "leftblock ci"
    Then the exit code is 3
    And the published value is the compact JSON of the receipt for HEAD
    And the published value says the result is "failure"

  Scenario: The receipt never appears as a command-line value
    Given a repository whose committed policy runs the CI command "true" and the receipt store set to aws-ssm:/ci/receipts
    And the AWS CLI is replaced by a recording stand-in
    When I run "leftblock ci"
    Then the AWS CLI was given the value as file:// input
    And no AWS CLI argument contains the receipt

  Scenario: A receipt that cannot be published is reported and the run fails
    Given a repository whose committed policy runs the CI command "true" and the receipt store set to aws-ssm:/ci/receipts
    And the AWS CLI is replaced by a stand-in that refuses
    When I run "leftblock ci"
    Then the exit code is 1
    And stderr contains "Publishing the receipt to SSM failed: An error occurred (AccessDeniedException)"
    And the receipt for HEAD says the result is "success"

  Scenario: A failing command keeps its own exit status when publishing also fails
    Given a repository whose committed policy runs the CI command "exit 3" and the receipt store set to aws-ssm:/ci/receipts
    And the AWS CLI is replaced by a stand-in that refuses
    When I run "leftblock ci"
    Then the exit code is 3
    And stderr contains "Publishing the receipt to SSM failed"

  Scenario Outline: An invalid receipt store is refused before anything runs
    Given a repository whose committed policy runs the CI command "touch ci-ran" and the receipt store set to <store>
    And the AWS CLI is replaced by a recording stand-in
    When I run "leftblock ci"
    Then the exit code is 2
    And stderr contains "ci.receipt_store"
    And the CI command did not run
    And there is no receipt for HEAD
    And nothing was published to SSM

    Examples:
      | store                    |
      | aws-ssm:ci/receipts      |
      | aws-ssm:/ci/receipts/    |
      | aws-ssm:/                |
      | aws-ssm:                 |
      | aws-ssm://ci             |
      | aws-ssm:/ci receipts     |
      | s3:/ci/receipts          |

  Scenario: --no-status publishes nothing to SSM
    Given a repository whose committed policy runs the CI command "true" and the receipt store set to aws-ssm:/ci/receipts
    And the AWS CLI is replaced by a recording stand-in
    When I run "leftblock ci --no-status"
    Then the exit code is 0
    And the receipt for HEAD says the result is "success"
    And nothing was published to SSM

  Scenario: --dry-run names the SSM parameter and runs nothing
    Given a repository whose committed policy runs the CI command "touch ci-ran" and the receipt store set to aws-ssm:/ci/receipts
    And the AWS CLI is replaced by a recording stand-in
    When I run "leftblock ci --dry-run"
    Then the exit code is 0
    And stdout contains "would publish the receipt to SSM parameter /ci/receipts/"
    And the CI command did not run
    And there is no receipt for HEAD
    And nothing was published to SSM

  Scenario: The github-status store is the same as no setting
    Given a repository whose committed policy runs the CI command "true" and the receipt store set to github-status
    And the GitHub CLI is replaced by a recording stand-in
    And the AWS CLI is replaced by a recording stand-in
    When I run "leftblock ci"
    Then the exit code is 0
    And the commit status posted for HEAD has state "success" and context "leftblock/ci"
    And nothing was published to SSM
