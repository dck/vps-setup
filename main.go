package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/term"
)

const stepLabelWidth = 44

const (
	sshdConfigPath = "/etc/ssh/sshd_config"
	sshdBackupPath = sshdConfigPath + ".bak"
	sshdDropInDir  = "/etc/ssh/sshd_config.d"
	sshdDropInPath = sshdDropInDir + "/00-vps-setup.conf"
	sshdBinary     = "$(command -v sshd || echo /usr/sbin/sshd)"
)

const addToSudoGroupCmd = `if getent group sudo >/dev/null; then group=sudo; ` +
	`elif getent group wheel >/dev/null; then group=wheel; ` +
	`else echo 'neither a sudo nor a wheel group exists on this host' >&2; exit 1; fi; ` +
	`usermod -aG "$group" %s`

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiBlue   = "\033[34m"
	ansiCyan   = "\033[36m"
)

var (
	colorEnabled   = os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && term.IsTerminal(int(os.Stdout.Fd()))
	usernameRegexp = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*[$]?$`)
)

type sshDirective struct {
	Key   string
	Value string
}

type publicKeyOption struct {
	Path    string
	Data    string
	Summary string
}

type stepState struct {
	start time.Time
}

type verifyAuth struct {
	Signers      []ssh.Signer
	Source       string
	IdentityFile string
}

func main() {
	reader := bufio.NewReader(os.Stdin)

	printBanner()
	printSection("Collect inputs")

	host, displayHost, displayPort := normalizeHost(prompt(reader, "Server host/IP"))

	rootPass := promptSecret("Root password")
	username := promptUsername(reader)
	userPass := promptSecret("New user password")

	pubKeyPath, pubKeyData := pickPubKey(reader)
	infof("Using SSH key: %s", pubKeyPath)

	auth := mustResolveVerifyAuth(pubKeyPath, pubKeyData)
	infof("Verifying the new user login with: %s", auth.Source)

	printPlan(host, username, pubKeyPath)
	confirm(reader, "Proceed with provisioning")

	printSection("Provision server")

	var rootClient *ssh.Client
	mustStep("Connect as root", func() error {
		var err error
		rootClient, err = sshConnect(host, "root", rootPass)
		return err
	})
	defer rootClient.Close()

	mustStep(fmt.Sprintf("Ensure user %s exists", username), func() error {
		quoted := shellQuote(username)
		return run(rootClient, fmt.Sprintf("id -u %s >/dev/null 2>&1 || useradd -m -s /bin/bash %s", quoted, quoted))
	})

	mustStep("Set user password", func() error {
		return runStdin(rootClient, "chpasswd", fmt.Sprintf("%s:%s\n", username, userPass))
	})

	mustStep("Ensure sudo group membership", func() error {
		return run(rootClient, fmt.Sprintf(addToSudoGroupCmd, shellQuote(username)))
	})

	mustStep("Install selected SSH key", func() error {
		return installPublicKey(rootClient, username, pubKeyData)
	})

	mustStep("Back up sshd_config", func() error {
		return run(rootClient, fmt.Sprintf("cp -n %s %s", sshdConfigPath, sshdBackupPath))
	})

	mustStep("Harden sshd_config", func() error {
		return hardenSSHConfig(rootClient, username)
	})

	mustStep("Validate sshd_config", func() error {
		return run(rootClient, sshdBinary+" -t")
	})

	mustStep("Verify effective sshd config", func() error {
		return verifyEffectiveSSHConfig(rootClient, username)
	})

	mustStep("Restart SSH service", func() error {
		return run(rootClient, restartSSHServiceCommand())
	})

	verifyStep := beginStep("Verify new user SSH login")
	newClient, err := sshConnectWithSigners(host, username, auth.Signers)
	if err != nil {
		verifyStep.fail()
		warnf("Verification failed; attempting rollback of sshd_config.")

		rollbackStep := beginStep("Rollback sshd_config")
		if rollbackErr := rollback(rootClient); rollbackErr != nil {
			rollbackStep.fail()
			fatal(fmt.Errorf("verification failed: %w\nrollback failed: %v", err, rollbackErr), "verify new user SSH login")
		}
		rollbackStep.succeed()
		warnf("Rollback completed; the previous sshd_config has been restored.")
		fatal(err, "verify new user SSH login")
	}
	verifyStep.succeed()
	defer newClient.Close()

	cleanupStep := beginStep("Remove sshd backup")
	if err := runSudo(newClient, userPass, "rm "+sshdBackupPath); err != nil {
		cleanupStep.warn()
		warnf("Provisioning succeeded, but %s is still present: %v", sshdBackupPath, err)
	} else {
		cleanupStep.succeed()
	}

	printSection("Done")
	successf("Server provisioned successfully.")
	printField("SSH command", sshCommand(username, displayHost, displayPort, auth.IdentityFile))
}

func prompt(r *bufio.Reader, label string) string {
	fmt.Printf("%s: ", promptLabel(label))
	text, err := r.ReadString('\n')
	if err != nil {
		fatal(err, "reading "+label)
	}

	text = strings.TrimSpace(text)
	if text == "" {
		fatal(errors.New("input required"), label)
	}
	return text
}

func promptSecret(label string) string {
	fmt.Printf("%s: ", promptLabel(label))
	passBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	fatal(err, "reading "+label)
	if len(passBytes) == 0 {
		fatal(errors.New("input required"), label)
	}
	return string(passBytes)
}

func promptUsername(r *bufio.Reader) string {
	username := prompt(r, "New username")
	if !usernameRegexp.MatchString(username) {
		fatal(errors.New("must start with a letter or underscore and contain only letters, digits, dots, dashes, or underscores"), "validating username")
	}
	return username
}

func confirm(r *bufio.Reader, msg string) {
	fmt.Printf("%s [y/N]: ", promptLabel(msg))
	text, err := r.ReadString('\n')
	if err != nil {
		fatal(err, "reading confirmation")
	}

	if strings.ToLower(strings.TrimSpace(text)) != "y" {
		fmt.Println()
		warnf("Aborted by user.")
		os.Exit(0)
	}
}

func pickPubKey(r *bufio.Reader) (string, string) {
	home, err := os.UserHomeDir()
	fatal(err, "getting home dir")

	sshDir := filepath.Join(home, ".ssh")
	matches, err := filepath.Glob(filepath.Join(sshDir, "*.pub"))
	fatal(err, "scanning ~/.ssh/")

	sort.Strings(matches)

	var options []publicKeyOption
	var skipped []string

	for _, match := range matches {
		data, readErr := os.ReadFile(match)
		if readErr != nil {
			skipped = append(skipped, fmt.Sprintf("%s (%v)", filepath.Base(match), readErr))
			continue
		}

		summary, ok := summarizePubKey(string(data))
		if !ok {
			skipped = append(skipped, fmt.Sprintf("%s (invalid public key format)", filepath.Base(match)))
			continue
		}

		options = append(options, publicKeyOption{
			Path:    match,
			Data:    string(data),
			Summary: summary,
		})
	}

	if len(options) == 0 {
		fatal(errors.New("no readable .pub keys found in ~/.ssh/"), "listing local SSH public keys")
	}

	printSection("Available SSH public keys")
	for _, skip := range skipped {
		warnf("Skipping %s", skip)
	}
	for i, option := range options {
		fmt.Printf("  %s %s\n", dim(fmt.Sprintf("[%d]", i+1)), fmt.Sprintf("%s (%s)", filepath.Base(option.Path), option.Summary))
	}

	fmt.Printf("%s [1]: ", promptLabel("Pick a key"))
	text, err := r.ReadString('\n')
	if err != nil {
		fatal(err, "reading SSH key selection")
	}

	text = strings.TrimSpace(text)
	idx := 0
	if text != "" {
		choice, convErr := strconv.Atoi(text)
		if convErr != nil || choice < 1 || choice > len(options) {
			fatal(fmt.Errorf("choose a number between 1 and %d", len(options)), "selecting SSH key")
		}
		idx = choice - 1
	}

	return options[idx].Path, options[idx].Data
}

func summarizePubKey(data string) (string, bool) {
	parts := strings.Fields(data)
	if len(parts) < 2 {
		return "", false
	}

	if len(parts) >= 3 {
		return parts[0] + " ..." + parts[2], true
	}
	return parts[0] + " ..." + shorten(parts[1], 16), true
}

func sshConnect(host, user, password string) (*ssh.Client, error) {
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	}
	return ssh.Dial("tcp", host, cfg)
}

func normalizeHost(input string) (string, string, string) {
	if host, port, err := net.SplitHostPort(input); err == nil {
		if host == "" || port == "" {
			fatal(errors.New("host and port are required"), "validating Server host/IP")
		}
		if !validPort(port) {
			fatal(errors.New("port must be between 1 and 65535"), "validating Server host/IP")
		}
		return net.JoinHostPort(host, port), host, port
	}

	if strings.HasPrefix(input, "[") && strings.HasSuffix(input, "]") {
		host := strings.TrimSuffix(strings.TrimPrefix(input, "["), "]")
		if host == "" {
			fatal(errors.New("host is required"), "validating Server host/IP")
		}
		return net.JoinHostPort(host, "22"), host, "22"
	}

	if strings.Count(input, ":") > 1 {
		return net.JoinHostPort(input, "22"), input, "22"
	}

	if !strings.Contains(input, ":") {
		return net.JoinHostPort(input, "22"), input, "22"
	}

	fatal(fmt.Errorf("invalid host or host:port value %q", input), "validating Server host/IP")
	return "", "", ""
}

func mustResolveVerifyAuth(pubKeyPath, pubKeyData string) verifyAuth {
	auth, err := resolveVerifyAuth(pubKeyPath, pubKeyData)
	fatal(err, "resolving the key used to verify the new user login")
	return auth
}

func resolveVerifyAuth(pubKeyPath, pubKeyData string) (verifyAuth, error) {
	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pubKeyData))
	if err != nil {
		return verifyAuth{}, fmt.Errorf("parsing public key %s: %w", pubKeyPath, err)
	}

	if signer, ok := agentSignerFor(pubKey); ok {
		return verifyAuth{Signers: []ssh.Signer{signer}, Source: "ssh-agent"}, nil
	}

	privKeyPath := strings.TrimSuffix(pubKeyPath, ".pub")
	keyData, err := os.ReadFile(privKeyPath)
	if err != nil {
		return verifyAuth{}, fmt.Errorf("no matching key in ssh-agent and no readable private key at %s: %w", privKeyPath, err)
	}

	signer, err := parseSigner(privKeyPath, keyData)
	if err != nil {
		return verifyAuth{}, err
	}
	return verifyAuth{Signers: []ssh.Signer{signer}, Source: privKeyPath, IdentityFile: privKeyPath}, nil
}

func agentSignerFor(pubKey ssh.PublicKey) (ssh.Signer, bool) {
	socket := os.Getenv("SSH_AUTH_SOCK")
	if socket == "" {
		return nil, false
	}

	conn, err := net.Dial("unix", socket)
	if err != nil {
		return nil, false
	}

	signers, err := agent.NewClient(conn).Signers()
	if err != nil {
		conn.Close()
		return nil, false
	}

	wanted := pubKey.Marshal()
	for _, signer := range signers {
		if bytes.Equal(signer.PublicKey().Marshal(), wanted) {
			return signer, true
		}
	}

	conn.Close()
	return nil, false
}

func parseSigner(privKeyPath string, keyData []byte) (ssh.Signer, error) {
	signer, err := ssh.ParsePrivateKey(keyData)
	if err == nil {
		return signer, nil
	}

	var passphraseMissing *ssh.PassphraseMissingError
	if !errors.As(err, &passphraseMissing) {
		return nil, fmt.Errorf("parsing private key %s: %w", privKeyPath, err)
	}

	fmt.Printf("%s: ", promptLabel(fmt.Sprintf("Private key passphrase for %s", privKeyPath)))
	passBytes, readErr := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if readErr != nil {
		return nil, fmt.Errorf("reading private key passphrase: %w", readErr)
	}

	signer, err = ssh.ParsePrivateKeyWithPassphrase(keyData, passBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing private key %s with passphrase: %w", privKeyPath, err)
	}
	return signer, nil
}

func sshConnectWithSigners(host, user string, signers []ssh.Signer) (*ssh.Client, error) {
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signers...)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	}
	return ssh.Dial("tcp", host, cfg)
}

func installPublicKey(client *ssh.Client, username, pubKeyData string) error {
	sshDir := fmt.Sprintf("/home/%s/.ssh", username)
	authKeys := sshDir + "/authorized_keys"

	key := shellQuote(strings.TrimSpace(pubKeyData))

	commands := []string{
		fmt.Sprintf("mkdir -p %s", shellQuote(sshDir)),
		fmt.Sprintf("touch %s", shellQuote(authKeys)),
		fmt.Sprintf("grep -qxF %s %s || printf '%%s\\n' %s >> %s", key, shellQuote(authKeys), key, shellQuote(authKeys)),
		fmt.Sprintf("chmod 700 %s", shellQuote(sshDir)),
		fmt.Sprintf("chmod 600 %s", shellQuote(authKeys)),
		fmt.Sprintf("chown -R %s:%s %s", shellQuote(username), shellQuote(username), shellQuote(sshDir)),
	}

	for _, cmd := range commands {
		if err := run(client, cmd); err != nil {
			return err
		}
	}
	return nil
}

func hardeningDirectives(username string) []sshDirective {
	return []sshDirective{
		{Key: "PermitRootLogin", Value: "no"},
		{Key: "PasswordAuthentication", Value: "no"},
		{Key: "KbdInteractiveAuthentication", Value: "no"},
		{Key: "PubkeyAuthentication", Value: "yes"},
		{Key: "AllowUsers", Value: username},
		{Key: "X11Forwarding", Value: "no"},
		{Key: "MaxAuthTries", Value: "3"},
	}
}

func hardenSSHConfig(client *ssh.Client, username string) error {
	directives := hardeningDirectives(username)

	if sshdUsesDropIns(client) {
		var block strings.Builder
		for _, directive := range directives {
			fmt.Fprintf(&block, "%s %s\n", directive.Key, directive.Value)
		}

		return run(client, fmt.Sprintf(
			"mkdir -p %s && printf '%%s' %s > %s && chmod 644 %s",
			sshdDropInDir, shellQuote(block.String()), sshdDropInPath, sshdDropInPath,
		))
	}

	for _, directive := range directives {
		cmd := fmt.Sprintf(
			`sed -i '/^\s*#\?\s*%s\b/d' %s && printf '%%s\n' %s >> %s`,
			directive.Key,
			sshdConfigPath,
			shellQuote(fmt.Sprintf("%s %s", directive.Key, directive.Value)),
			sshdConfigPath,
		)
		if err := run(client, cmd); err != nil {
			return err
		}
	}
	return nil
}

func sshdUsesDropIns(client *ssh.Client) bool {
	pattern := `^[[:space:]]*Include[[:space:]]+` + regexp.QuoteMeta(sshdDropInDir) + `/`
	return run(client, fmt.Sprintf("grep -qE %s %s", shellQuote(pattern), sshdConfigPath)) == nil
}

func verifyEffectiveSSHConfig(client *ssh.Client, username string) error {
	out, err := runOutput(client, sshdBinary+" -T")
	if err != nil {
		return err
	}

	effective := map[string][]string{}
	for _, line := range strings.Split(out, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), " ")
		if !found {
			continue
		}
		key = strings.ToLower(key)
		effective[key] = append(effective[key], value)
	}

	for _, directive := range hardeningDirectives(username) {
		values := effective[strings.ToLower(directive.Key)]
		if slices.Contains(values, directive.Value) {
			continue
		}
		return fmt.Errorf(
			"sshd reports %s = %q but %q was requested; a drop-in under %s or an earlier directive in %s is overriding it",
			directive.Key, strings.Join(values, ", "), directive.Value, sshdDropInDir, sshdConfigPath,
		)
	}
	return nil
}

func restartSSHServiceCommand() string {
	return "(systemctl restart sshd || systemctl restart ssh)"
}

func run(client *ssh.Client, cmd string) error {
	sess, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("creating session: %w", err)
	}
	defer sess.Close()

	out, err := sess.CombinedOutput(cmd)
	if err != nil {
		message := strings.TrimSpace(string(out))
		if message == "" {
			return fmt.Errorf("running %q: %w", cmd, err)
		}
		return fmt.Errorf("running %q: %w\nremote output:\n%s", cmd, err, message)
	}
	return nil
}

func runStdin(client *ssh.Client, cmd, stdin string) error {
	sess, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("creating session: %w", err)
	}
	defer sess.Close()

	sess.Stdin = strings.NewReader(stdin)

	out, err := sess.CombinedOutput(cmd)
	if err != nil {
		message := strings.TrimSpace(string(out))
		if message == "" {
			return fmt.Errorf("running %q: %w", cmd, err)
		}
		return fmt.Errorf("running %q: %w\nremote output:\n%s", cmd, err, message)
	}
	return nil
}

func runOutput(client *ssh.Client, cmd string) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("creating session: %w", err)
	}
	defer sess.Close()

	var stderr strings.Builder
	sess.Stderr = &stderr

	out, err := sess.Output(cmd)
	if err != nil {
		message := strings.TrimSpace(stderr.String())
		if message == "" {
			return "", fmt.Errorf("running %q: %w", cmd, err)
		}
		return "", fmt.Errorf("running %q: %w\nremote output:\n%s", cmd, err, message)
	}
	return string(out), nil
}

func runSudo(client *ssh.Client, password, cmd string) error {
	sess, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("creating sudo session: %w", err)
	}
	defer sess.Close()

	stdin, err := sess.StdinPipe()
	if err != nil {
		return fmt.Errorf("opening sudo stdin: %w", err)
	}

	go func() {
		fmt.Fprintln(stdin, password)
		stdin.Close()
	}()

	fullCmd := fmt.Sprintf("sudo -S -p '' sh -c %s", shellQuote(cmd))
	out, err := sess.CombinedOutput(fullCmd)
	if err != nil {
		message := strings.TrimSpace(string(out))
		if message == "" {
			return fmt.Errorf("running sudo command %q: %w", cmd, err)
		}
		return fmt.Errorf("running sudo command %q: %w\nremote output:\n%s", cmd, err, message)
	}
	return nil
}

func rollback(client *ssh.Client) error {
	cmd := fmt.Sprintf(
		"rm -f %s && cp %s %s && %s",
		sshdDropInPath, sshdBackupPath, sshdConfigPath, restartSSHServiceCommand(),
	)
	return run(client, cmd)
}

func fatal(err error, context string) {
	if err == nil {
		return
	}
	printError(context, err)
	os.Exit(1)
}

func mustStep(label string, fn func() error) {
	step := beginStep(label)
	if err := fn(); err != nil {
		step.fail()
		fatal(err, label)
	}
	step.succeed()
}

func beginStep(label string) stepState {
	fmt.Printf("  %s ", accent(padRight(label, stepLabelWidth, '.')))
	return stepState{start: time.Now()}
}

func (s stepState) succeed() {
	s.finish("OK", ansiGreen)
}

func (s stepState) warn() {
	s.finish("WARN", ansiYellow)
}

func (s stepState) fail() {
	s.finish("FAIL", ansiRed)
}

func (s stepState) finish(label, color string) {
	fmt.Printf("%s %s\n", badge(label, color), dim("("+formatElapsed(time.Since(s.start))+")"))
}

func printBanner() {
	line := strings.Repeat("=", 68)
	fmt.Println(accent(line))
	fmt.Println(accent("VPS day-0 bootstrap"))
	fmt.Println(dim("Create a user, install an SSH key, harden SSH, and verify access"))
	fmt.Println(accent(line))
}

func printSection(title string) {
	line := strings.Repeat("-", len(title))
	fmt.Println()
	fmt.Println(accent(title))
	fmt.Println(dim(line))
}

func printPlan(host, username, pubKeyPath string) {
	printSection("Provisioning plan")
	printField("Host", host)
	printField("User", username)
	printField("SSH key", pubKeyPath)
	fmt.Println()
	printPlanItem(1, "Create the user and grant sudo access")
	printPlanItem(2, "Install the selected SSH public key")
	printPlanItem(3, "Back up and harden sshd_config")
	printPlanItem(4, "Validate and restart the SSH service")
	printPlanItem(5, "Verify login and clean up the backup")
}

func sshCommand(user, host, port, identityFile string) string {
	args := []string{"ssh"}
	if identityFile != "" {
		args = append(args, "-i", identityFile)
	}
	if port != "" && port != "22" {
		args = append(args, "-p", port)
	}
	return strings.Join(append(args, user+"@"+host), " ")
}

func validPort(port string) bool {
	value, err := strconv.Atoi(port)
	return err == nil && value >= 1 && value <= 65535
}

func printPlanItem(index int, description string) {
	fmt.Printf("  %s %s\n", dim(fmt.Sprintf("%d.", index)), description)
}

func printField(label, value string) {
	fmt.Printf("  %s %s\n", dim(padRight(label+":", 12, ' ')), value)
}

func infof(format string, args ...any) {
	fmt.Printf("%s %s\n", badge("INFO", ansiBlue), fmt.Sprintf(format, args...))
}

func warnf(format string, args ...any) {
	fmt.Printf("%s %s\n", badge("WARN", ansiYellow), fmt.Sprintf(format, args...))
}

func successf(format string, args ...any) {
	fmt.Printf("%s %s\n", badge("OK", ansiGreen), fmt.Sprintf(format, args...))
}

func printError(context string, err error) {
	line := strings.Repeat("-", 68)
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, paint(line, ansiBold, ansiRed))
	fmt.Fprintln(os.Stderr, badge("FAIL", ansiRed), paint("Provisioning failed", ansiBold, ansiRed))
	fmt.Fprintf(os.Stderr, "%s %s\n", dim("Context:"), context)
	fmt.Fprintln(os.Stderr, dim("Details:"))
	fmt.Fprintln(os.Stderr, indentBlock(err.Error(), "  "))
	fmt.Fprintln(os.Stderr, paint(line, ansiBold, ansiRed))
}

func promptLabel(label string) string {
	return paint(label, ansiBold, ansiBlue)
}

func accent(text string) string {
	return paint(text, ansiBold, ansiCyan)
}

func dim(text string) string {
	return paint(text, ansiDim)
}

func badge(label, color string) string {
	return paint("["+label+"]", ansiBold, color)
}

func paint(text string, codes ...string) string {
	if !colorEnabled {
		return text
	}
	return strings.Join(codes, "") + text + ansiReset
}

func shellQuote(text string) string {
	return "'" + strings.ReplaceAll(text, "'", `'"'"'`) + "'"
}

func padRight(text string, width int, fill byte) string {
	if len(text) >= width {
		return text
	}
	return text + strings.Repeat(string(fill), width-len(text))
}

func shorten(text string, max int) string {
	if len(text) <= max {
		return text
	}
	if max <= 3 {
		return text[:max]
	}
	return text[:max-3] + "..."
}

func formatElapsed(d time.Duration) string {
	if d < time.Second {
		return d.Round(10 * time.Millisecond).String()
	}
	return d.Round(100 * time.Millisecond).String()
}

func indentBlock(text, prefix string) string {
	text = strings.TrimRight(text, "\n")
	if text == "" {
		return prefix
	}

	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = prefix + line
	}
	return strings.Join(lines, "\n")
}
