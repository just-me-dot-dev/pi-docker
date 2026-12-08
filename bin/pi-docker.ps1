#Requires -Version 5.1
<#
.SYNOPSIS
	Runs the pi coding agent in a hardened container (Windows wrapper).

.DESCRIPTION
	PowerShell port of bin/pi-docker for Windows with Docker Desktop or Podman.
	Wrapper options must come first. Everything after them, or after "--", is
	passed to pi unchanged. Run "pi-docker.ps1 --help" for the options.
	See README.md for usage and docs/threat-model.md for the security model.
#>

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

# Settings, overridable from the environment
$Image = if ($env:PI_DOCKER_IMAGE) { $env:PI_DOCKER_IMAGE } else { 'pi-docker:latest' }
$GateImage = if ($env:PI_DOCKER_GATE_IMAGE) { $env:PI_DOCKER_GATE_IMAGE } else { 'pi-docker-gate:latest' }
$StateDir = if ($env:PI_DOCKER_HOME) { $env:PI_DOCKER_HOME } else { Join-Path $HOME '.pi-docker' }
$Memory = if ($env:PI_DOCKER_MEMORY) { $env:PI_DOCKER_MEMORY } else { '4g' }
$Pids = if ($env:PI_DOCKER_PIDS) { $env:PI_DOCKER_PIDS } else { '1024' }
$Cpus = $env:PI_DOCKER_CPUS
$StateRoot = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'pi-docker' } else { Join-Path $HOME '.local/state/pi-docker' }
$GitSigDir = Join-Path $StateRoot 'git'
$QuarantineDir = Join-Path $StateRoot 'quarantine'
$ProtectedGit = ''

# Fixed values of the image
$ContainerHome = '/home/pi'
$ImageUid = '1000'
$ImageGid = '1000'

# OAuth callback ports of pi's providers (OpenAI 1455, Radius 1456,
# Anthropic 53692). Providers with a random port fall back to pasting the URL.
$OAuthPorts = @(1455, 1456, 53692)

function Show-Usage {
	<#
	.SYNOPSIS
		Prints the help text.
	#>
	@'
Usage: pi-docker [wrapper options] [--] [pi arguments]

Runs pi in a hardened container with the current directory mounted.
Wrapper options must come first. Everything after them, or after "--",
is passed to pi unchanged.

Wrapper options:
  --build [args]     Build the image, passing [args] to "docker build"
  --login            Publish the OAuth callback ports for this run
  --shell            Start bash in the container instead of pi
  --mount-ro PATH    Mount PATH read-only (repeatable)
  --env NAME         Pass the host variable NAME into the container (repeatable)
  --unsafe-git       Do not mount .git/hooks and .git/config read-only
  --help             Show this help

Environment:
  PI_DOCKER_IMAGE    Image tag (default: pi-docker:latest)
  PI_DOCKER_GATE_IMAGE  Image that reviews pi's state folder
                     (default: pi-docker-gate:latest)
  PI_DOCKER_HOME     Host directory mounted as ~/.pi (default: ~/.pi-docker)
  PI_DOCKER_ENGINE   docker or podman (default: auto-detect)
  PI_DOCKER_USER     Value for --user (default: the image user)
  PI_DOCKER_MEMORY   Memory limit (default: 4g)
  PI_DOCKER_PIDS     Process limit (default: 1024)
  PI_DOCKER_CPUS     CPU limit (default: none)
'@
}

function Write-Failure([string]$Message) {
	<#
	.SYNOPSIS
		Prints an error message and exits.
	#>
	[Console]::Error.WriteLine("pi-docker: $Message")
	exit 1
}

function Get-Engine {
	<#
	.SYNOPSIS
		Returns docker or podman, honouring PI_DOCKER_ENGINE.
	#>
	if ($env:PI_DOCKER_ENGINE) { return $env:PI_DOCKER_ENGINE }
	foreach ($name in @('docker', 'podman')) {
		if (Get-Command $name -ErrorAction SilentlyContinue) { return $name }
	}
	Write-Failure 'neither docker nor podman found in PATH'
}

function Test-Podman([string]$Engine) {
	<#
	.SYNOPSIS
		Returns true when the engine is Podman, also when it hides behind "docker".
	#>
	$version = & $Engine --version 2>$null
	return ($version -match 'podman')
}

function ConvertTo-ContainerPath([string]$Path) {
	<#
	.SYNOPSIS
		Returns the container path for a host path (C:\x\y becomes /c/x/y).
	#>
	if ($Path -match '^([A-Za-z]):[\\/]*(.*)$') {
		$rest = ($Matches[2] -replace '\\', '/').TrimEnd('/')
		$drive = $Matches[1].ToLower()
		if ($rest) { return "/$drive/$rest" }
		return "/$drive"
	}
	if ($Path.StartsWith('/')) { return $Path.TrimEnd('/') }
	Write-Failure "unsupported path (network shares cannot be mounted): $Path"
}

function Format-BindMount([string]$Source, [string]$Target, [switch]$ReadOnly) {
	<#
	.SYNOPSIS
		Returns a --mount value for a bind mount.
	#>
	if ("$Source$Target".Contains(',')) { Write-Failure "paths with commas cannot be mounted: $Source" }
	$value = "type=bind,src=$Source,dst=$Target"
	if ($ReadOnly) { $value += ',readonly' }
	return $value
}

function Test-Within([string]$Path, [string]$Parent) {
	<#
	.SYNOPSIS
		Returns true when Path is Parent or lies below it, ignoring case.
	#>
	$p = $Path.Replace('/', '\').TrimEnd('\')
	$q = $Parent.Replace('/', '\').TrimEnd('\')
	return ($p -ieq $q) -or $p.StartsWith("$q\", [StringComparison]::OrdinalIgnoreCase)
}

function Get-ProtectedPath {
	<#
	.SYNOPSIS
		Returns the host paths the agent must never see writable: credentials,
		shell and PowerShell profiles, autostart folders, the host pi
		configuration and what it links to, and pi-docker's state.
	#>
	$names = @('.ssh', '.gnupg', '.aws', '.azure', '.kube', '.docker', '.netrc', '.gitconfig',
		'.git-credentials', '.config/git', '.config/gh', '.config/gcloud', '.config/pi-docker',
		'.pi', '.agents', '.pi-docker', '.bashrc', '.bash_profile', '.profile', '.zshrc', '.local/bin', 'bin',
		'Documents/WindowsPowerShell', 'Documents/PowerShell')
	$paths = @($names | ForEach-Object { Join-Path $HOME $_ })
	if ($env:APPDATA) {
		$paths += Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'
		$paths += Join-Path $env:APPDATA 'gcloud'
	}
	# Folders and files that the host pi configuration links to
	foreach ($dir in @((Join-Path $HOME '.pi'), (Join-Path $HOME '.agents'))) {
		if (-not (Test-Path -LiteralPath $dir)) { continue }
		Get-ChildItem -LiteralPath $dir -Recurse -Depth 2 -Force -ErrorAction SilentlyContinue |
			Where-Object { $_.LinkType } |
			ForEach-Object {
				$target = [string]@($_.Target)[0]
				if ($target) { $paths += [IO.Path]::GetFullPath([IO.Path]::Combine((Split-Path $_.FullName -Parent), $target)) }
			}
	}
	return $paths + @($StateDir, $StateRoot)
}

function Test-Workspace([string]$Cwd) {
	<#
	.SYNOPSIS
		Refuses working directories that would expose too much or clash.
	#>
	$homeDir = (Resolve-Path $HOME).ProviderPath
	if (Test-Within $homeDir $Cwd) {
		Write-Failure 'refusing to mount your home directory or a folder above it; cd into a project first'
	}
	if ((Get-Item -LiteralPath $Cwd -Force).LinkType) {
		Write-Failure "the working directory is a link; cd into its target: $Cwd"
	}
	foreach ($path in Get-ProtectedPath) {
		if ((Test-Within $Cwd $path) -or (Test-Within $path $Cwd)) {
			Write-Failure "refusing to mount ${Cwd}: it touches $path, which the agent could use to run code on your host"
		}
	}
	$target = ConvertTo-ContainerPath $Cwd
	if ($target -match '^/[a-z]$' -or $target -eq '/') {
		Write-Failure 'refusing to mount a drive root; cd into a project first'
	}
	if ($target -match '^/(bin|dev|etc|lib|proc|sbin|sys|usr)(/|$)' -or $target -like "$ContainerHome*") {
		Write-Failure "the working directory clashes with a container path: $Cwd"
	}
}

function Get-UnsafeGitKey([string]$File) {
	<#
	.SYNOPSIS
		Returns the keys of a git config file that are not on the list of keys
		known not to run code. Without git on the host, nothing can run them.
	#>
	if (-not (Get-Command git -ErrorAction SilentlyContinue)) { return @() }
	$safe = '^(core\.(repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|' +
	'precomposeunicode|symlinks|worktree|autocrlf|eol|quotepath|sharedrepository)|' +
	'extensions\.(objectformat|worktreeconfig)|remote\..+\.(url|pushurl|fetch|tagopt)|' +
	'branch\..+\.(remote|merge|rebase)|submodule\..+\.(url|active)|user\.(name|email)|' +
	'init\.defaultbranch|gc\.auto|pull\.rebase|fetch\.prune|push\.default)$'
	$keys = @()
	try { $keys = @(& git config --file $File --name-only --list 2>$null) } catch { $keys = @() }
	return @($keys | Where-Object { $_ -and ($_.ToLower() -notmatch $safe) })
}

function ConvertTo-Finding([string]$Item, [string]$Reason) {
	<#
	.SYNOPSIS
		Returns one risky part of the git metadata and why it is risky.
	#>
	return [pscustomobject]@{ Item = $Item; Reason = $Reason }
}

function Get-RiskyGitDir([string]$Dir, [string]$Parent) {
	<#
	.SYNOPSIS
		Returns every part of a git directory that could make git on the host
		run code. Only a git directory of a submodule or worktree may have a
		commondir, and it must point at Parent. Config and hooks of the
		protected main repository are read-only and skipped.
	#>
	# A commondir makes git read config and hooks from another folder
	$common = Join-Path $Dir 'commondir'
	if (Test-Path -LiteralPath $common) {
		$target = ''
		try {
			$line = [string](Get-Content -LiteralPath $common -TotalCount 1)
			$target = [IO.Path]::GetFullPath([IO.Path]::Combine($Dir, $line.Trim()))
		}
		catch { $target = '' }
		if (-not $Parent -or -not $target -or -not (Test-Within $target $Parent) -or -not (Test-Within $Parent $target)) {
			ConvertTo-Finding $common 'redirects git to other metadata'
		}
	}

	# Config keys that run commands
	foreach ($name in @('config', 'config.worktree')) {
		if ($Dir -eq $script:ProtectedGit -and $name -eq 'config') { continue }
		$file = Join-Path $Dir $name
		if (-not (Test-Path -LiteralPath $file)) { continue }
		if ((Get-Item -LiteralPath $file -Force).LinkType) { ConvertTo-Finding $file 'is a link'; continue }
		$keys = @(Get-UnsafeGitKey $file)
		if ($keys.Count -gt 0) { ConvertTo-Finding $file "sets $($keys[0])" }
	}

	# Hooks other than the samples git installs
	if ($Dir -eq $script:ProtectedGit) { return }
	$hooks = Join-Path $Dir 'hooks'
	if (-not (Test-Path -LiteralPath $hooks)) { return }
	if ((Get-Item -LiteralPath $hooks -Force).LinkType) { ConvertTo-Finding $hooks 'is a link'; return }
	Get-ChildItem -LiteralPath $hooks -Recurse -Force -File -ErrorAction SilentlyContinue |
		Where-Object { $_.Name -notlike '*.sample' } |
		ForEach-Object { ConvertTo-Finding $_.FullName 'is a hook' }
}

function Get-GitEntryFinding([System.IO.FileSystemInfo]$Entry) {
	<#
	.SYNOPSIS
		Returns the risky parts of one .git entry: a folder with its submodules
		and worktrees, a file that points elsewhere, or a link.
	#>
	if ($Entry.LinkType) { ConvertTo-Finding $Entry.FullName 'is a link'; return }
	if ($Entry.PSIsContainer) {
		Get-RiskyGitDir $Entry.FullName ''
		foreach ($sub in @('modules', 'worktrees')) {
			$root = Join-Path $Entry.FullName $sub
			if (-not (Test-Path -LiteralPath $root)) { continue }
			Get-ChildItem -LiteralPath $root -Recurse -Force -File -Filter HEAD -ErrorAction SilentlyContinue | ForEach-Object {
				$dir = $_.DirectoryName
				if ((Test-Path -LiteralPath (Join-Path $dir 'config')) -or (Test-Path -LiteralPath (Join-Path $dir 'commondir'))) {
					Get-RiskyGitDir $dir $Entry.FullName
				}
			}
		}
		return
	}

	# A .git file names the real git directory; check it unless it is a
	# submodule or worktree of a repository in the project
	$line = [string](Get-Content -LiteralPath $Entry.FullName -TotalCount 1)
	if ($line -notmatch '^gitdir: (.+)$') { ConvertTo-Finding $Entry.FullName 'points git to a missing folder'; return }
	$target = [IO.Path]::GetFullPath([IO.Path]::Combine($Entry.DirectoryName, $Matches[1].Trim()))
	if (-not (Test-Path -LiteralPath $target -PathType Container)) { ConvertTo-Finding $Entry.FullName 'points git to a missing folder'; return }
	if ($target -match '[\\/]\.git[\\/](modules|worktrees)[\\/]') { return }
	Get-RiskyGitDir $target ''
}

function Get-ItemHash([string]$Item) {
	<#
	.SYNOPSIS
		Returns a hash of what a git metadata entry says: the target of a link,
		or the content of a file.
	#>
	if (-not (Test-Path -LiteralPath $Item)) { return 'none' }
	$info = Get-Item -LiteralPath $Item -Force
	if ($info.LinkType) { return "link:$($info.Target)" }
	if ($info.PSIsContainer) { return 'none' }
	return (Get-FileHash -LiteralPath $Item -Algorithm SHA256).Hash.ToLower()
}

function Get-GitScan {
	<#
	.SYNOPSIS
		Returns every part of the project's git metadata that could make git on
		the host run code, as lines of path, reason and hash.
	#>
	$entries = @(Get-ChildItem -LiteralPath $Cwd -Recurse -Force -Filter '.git' -ErrorAction SilentlyContinue |
		Where-Object { $_.Name -eq '.git' -and $_.FullName -notmatch '[\\/]\.git[\\/]' })
	$lines = foreach ($entry in $entries) {
		foreach ($finding in @(Get-GitEntryFinding $entry)) {
			"$($finding.Item)`t$($finding.Reason)`t$(Get-ItemHash $finding.Item)"
		}
	}
	return @($lines)
}

function Get-TextHash([string]$Text) {
	<#
	.SYNOPSIS
		Returns the SHA-256 of a string in hex.
	#>
	$sha = [Security.Cryptography.SHA256]::Create()
	$bytes = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))
	return -join ($bytes | ForEach-Object { $_.ToString('x2') })
}

function Invoke-GitReview([string]$When) {
	<#
	.SYNOPSIS
		Compares the project's git metadata with its state after the last
		session and moves new parts that could run code on the host into the
		quarantine folder, unless you keep them. The first run in a project
		trusts what is there, except a commondir of the main repository.
	#>
	if ($UnsafeGit) { return }
	New-Item -ItemType Directory -Force -Path $GitSigDir | Out-Null
	$file = Join-Path $GitSigDir "$(Get-TextHash $Cwd).tsv"
	$current = @(Get-GitScan)
	$mainCommon = Join-Path (Join-Path $Cwd '.git') 'commondir'
	if (Test-Path -LiteralPath $file) {
		$known = @(Get-Content -LiteralPath $file)
		$new = @($current | Where-Object { $known -notcontains $_ })
	}
	else {
		$new = @($current | Where-Object { $_.StartsWith("$mainCommon`t") })
	}

	# Show what changed and ask whether to keep it
	if ($new.Count -gt 0) {
		if ($When -eq 'start') { $what = 'since the last pi-docker session' } else { $what = 'during the session' }
		[Console]::Error.WriteLine("! git metadata of this project changed $what")
		foreach ($line in $new) {
			$parts = $line.Split("`t")
			[Console]::Error.WriteLine("  $($parts[0].Substring([Math]::Min($Cwd.Length + 1, $parts[0].Length))) $($parts[1])")
		}
		[Console]::Error.WriteLine('  Git on your host would run what these name, for example when your')
		[Console]::Error.WriteLine('  prompt or editor calls git status.')
		$keep = $false
		if (-not [Console]::IsInputRedirected) {
			$answer = Read-Host '  Keep them? Only if you made these changes yourself. [y/N]'
			$keep = $answer -match '^(y|yes)$'
		}
		if ($keep) {
			Set-Content -LiteralPath $file -Value $current
			return
		}

		# Move them out of the project, keeping their paths
		$stamp = Join-Path $QuarantineDir (Get-Date -Format 'yyyyMMdd-HHmmss-fff')
		foreach ($line in $new) {
			$item = $line.Split("`t")[0]
			if (-not (Test-Path -LiteralPath $item)) { continue }
			$dest = Join-Path $stamp ($item -replace ':', '')
			New-Item -ItemType Directory -Force -Path (Split-Path $dest -Parent) | Out-Null
			Move-Item -LiteralPath $item -Destination $dest -Force
		}
		[Console]::Error.WriteLine("  moved to $stamp")
		$current = @(Get-GitScan)
	}
	Set-Content -LiteralPath $file -Value $current
}

function Invoke-StateTool([string]$Command, [string]$Stamp = '') {
	<#
	.SYNOPSIS
		Runs the state review of the gate image on pi's state folder, without
		a network, and returns its output. Only "revert" may write to the
		folder; Stamp names its quarantine folder.
	#>
	$store = Join-Path $StateRoot 'state'
	New-Item -ItemType Directory -Force -Path $store, $QuarantineDir | Out-Null
	$agent = Join-Path $StateDir 'agent'
	$toolArgs = @('--agent', '/state', '--store', '/store')
	if ($Stamp) { $toolArgs += @('--quarantine', "/quarantine/$Stamp") }
	$runArgs = @('run', '--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
		'--security-opt', 'no-new-privileges', '--pids-limit', '64', '--memory', '256m') +
	$UserArgs + @(
		'--tmpfs', '/tmp:rw,nosuid,nodev,size=16m',
		'--mount', (Format-BindMount $agent '/state' -ReadOnly:($Command -ne 'revert')),
		'--mount', (Format-BindMount $store '/store'),
		'--mount', (Format-BindMount $QuarantineDir '/quarantine'),
		'--entrypoint', 'python', $GateImage, '-m', 'pi_gate.state', $Command) + $toolArgs
	$output = @(& $Engine @runArgs)
	if ($LASTEXITCODE -ne 0) { Write-Failure "could not review $StateDir" }
	return $output
}

function Invoke-StateReview([string]$When) {
	<#
	.SYNOPSIS
		Compares pi's state folder with the state you accepted: logins,
		instructions, extensions, skills, packages and settings that load code.
		Every later session of every project would load them, so changes are
		undone unless you keep them.
	#>
	$changes = @(Invoke-StateTool 'scan' | Where-Object { $_ })
	if ($changes.Count -eq 0) { return }
	if ($When -eq 'start') { $what = 'since the last pi-docker session' } else { $what = 'during the session' }
	[Console]::Error.WriteLine("! pi's state folder changed $what")
	foreach ($line in $changes) {
		$parts = $line.Split("`t")
		[Console]::Error.WriteLine("  $($parts[0]) $($parts[1])")
	}
	[Console]::Error.WriteLine('  Later sessions of every project would load these.')
	$keep = $false
	if (-not [Console]::IsInputRedirected) {
		$answer = Read-Host '  Keep them? Only if you made these changes yourself. [y/N]'
		$keep = $answer -match '^(y|yes)$'
	}
	if ($keep) {
		Invoke-StateTool 'accept' | Out-Null
		return
	}

	# Undo them: settings come back, files move out, logins stay refused
	$stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
	Invoke-StateTool 'revert' $stamp | Out-Null
	[Console]::Error.WriteLine("  undone; files moved to $(Join-Path $QuarantineDir $stamp)")
}

function Protect-Git {
	<#
	.SYNOPSIS
		Mounts the project's git metadata so the agent cannot make git on the
		host run code: .git becomes a mount point that cannot be renamed, hooks
		and config are read-only, and a .git file of a worktree or submodule is
		read-only. Links are refused, because the engine would mount their
		target.
	#>
	$script:ProtectedGit = ''
	$git = Join-Path $Cwd '.git'
	if ($UnsafeGit -or -not (Test-Path -LiteralPath $git)) { return }
	$item = Get-Item -LiteralPath $git -Force
	if ($item.LinkType) { Write-Failure "$git is a link; pi-docker does not mount it. Use the real folder or start with --unsafe-git" }
	if (-not $item.PSIsContainer) {
		$ExtraArgs.Add('--mount')
		$ExtraArgs.Add((Format-BindMount $git "$WorkDir/.git" -ReadOnly))
		return
	}
	foreach ($part in @('hooks', 'config')) {
		$path = Join-Path $git $part
		if ((Test-Path -LiteralPath $path) -and (Get-Item -LiteralPath $path -Force).LinkType) {
			Write-Failure "$path is a link, which would mount its target into the container; remove it"
		}
	}
	$hooks = Join-Path $git 'hooks'
	if ((Test-Path -LiteralPath $hooks) -and -not (Test-Path -LiteralPath $hooks -PathType Container)) {
		Write-Failure "$hooks is not a folder; remove it"
	}
	New-Item -ItemType Directory -Force -Path $hooks | Out-Null
	$script:ProtectedGit = $git
	$ExtraArgs.Add('--mount')
	$ExtraArgs.Add((Format-BindMount $git "$WorkDir/.git"))
	$ExtraArgs.Add('--mount')
	$ExtraArgs.Add((Format-BindMount $hooks "$WorkDir/.git/hooks" -ReadOnly))
	$config = Join-Path $git 'config'
	if (Test-Path -LiteralPath $config -PathType Leaf) {
		$ExtraArgs.Add('--mount')
		$ExtraArgs.Add((Format-BindMount $config "$WorkDir/.git/config" -ReadOnly))
	}
}

# Parse wrapper options
$Engine = Get-Engine
$Login = $false
$ShellMode = $false
$UnsafeGit = $false
$ExtraArgs = New-Object System.Collections.Generic.List[string]
$i = 0
$done = $false
while (-not $done -and $i -lt $args.Count) {
	$arg = [string]$args[$i]
	switch -CaseSensitive ($arg) {
		'--build' {
			$buildArgs = @($args | Select-Object -Skip ($i + 1))
			$root = Split-Path $PSScriptRoot -Parent
			& $Engine build --tag $Image @buildArgs $root
			if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
			& $Engine build --target gate --tag $GateImage @buildArgs (Join-Path (Join-Path $root 'proxy') 'gate')
			exit $LASTEXITCODE
		}
		'--login' { $Login = $true }
		'--shell' { $ShellMode = $true }
		'--unsafe-git' { $UnsafeGit = $true }
		'--mount-ro' {
			if ($i + 1 -ge $args.Count) { Write-Failure '--mount-ro needs a path' }
			$i++
			$path = (Resolve-Path ([string]$args[$i])).ProviderPath
			$ExtraArgs.Add('--mount')
			$ExtraArgs.Add((Format-BindMount $path (ConvertTo-ContainerPath $path) -ReadOnly))
		}
		'--env' {
			if ($i + 1 -ge $args.Count) { Write-Failure '--env needs a variable name' }
			$i++
			$name = [string]$args[$i]
			# An unset variable would remove the image default, so skip it
			if (Test-Path "env:$name") {
				$ExtraArgs.Add('--env')
				$ExtraArgs.Add($name)
			}
			else {
				[Console]::Error.WriteLine("pi-docker: $name is not set on the host, not passing it")
			}
		}
		'--help' { Show-Usage; exit 0 }
		'--' { $i++; $done = $true; continue }
		default { $done = $true; continue }
	}
	if (-not $done) { $i++ }
}
$PiArgs = @($args | Select-Object -Skip $i)

# Check the image and the working directory
& $Engine image inspect $Image *> $null
if ($LASTEXITCODE -ne 0) { Write-Failure "image $Image not found; build it with: pi-docker --build" }
$Cwd = (Get-Location).ProviderPath
Test-Workspace $Cwd
$WorkDir = ConvertTo-ContainerPath $Cwd

# Prepare the persistent pi state directory (login, settings, sessions).
# Each project sees only its own sessions; the folder name is the one pi
# derives from the working directory.
& $Engine image inspect $GateImage *> $null
if ($LASTEXITCODE -ne 0) { Write-Failure "image $GateImage not found; build it with: pi-docker --build" }
New-Item -ItemType Directory -Force -Path (Join-Path $StateDir 'agent') | Out-Null
$StateDir = (Resolve-Path $StateDir).ProviderPath
$SessionSlug = '--' + ($WorkDir.TrimStart('/') -replace '[/\\:]', '-') + '--'
foreach ($part in @('agent', 'agent/sessions', "agent/sessions/$SessionSlug")) {
	$path = Join-Path $StateDir $part
	if ((Test-Path -LiteralPath $path) -and (Get-Item -LiteralPath $path -Force).LinkType) {
		Write-Failure "$path is a link, which would mount its target; remove it"
	}
}
$SessionDir = Join-Path (Join-Path (Join-Path $StateDir 'agent') 'sessions') $SessionSlug
New-Item -ItemType Directory -Force -Path $SessionDir | Out-Null

# Choose the user. Podman maps the host user with keep-id; Docker Desktop
# uses the image user.
$TmpfsUid = $ImageUid
$TmpfsGid = $ImageGid
$UserArgs = @()
if ($env:PI_DOCKER_USER) {
	$UserArgs = @('--user', $env:PI_DOCKER_USER)
	$parts = $env:PI_DOCKER_USER.Split(':')
	$TmpfsUid = $parts[0]
	if ($parts.Count -gt 1) { $TmpfsGid = $parts[1] }
}
elseif (Test-Podman $Engine) {
	$UserArgs = @('--userns=keep-id')
}
foreach ($arg in $UserArgs) { $ExtraArgs.Add($arg) }

# Protect git metadata that would run code on the host later, and check
# what changed since the last session
Protect-Git
Invoke-GitReview 'start'

# Check what changed in pi's state folder since the last session
Invoke-StateReview 'start'

# Pass the host git identity, so commits are attributed correctly
if (Get-Command git -ErrorAction SilentlyContinue) {
	$gitName = git config --get user.name 2>$null
	$gitMail = git config --get user.email 2>$null
	if ($gitName) {
		$env:GIT_AUTHOR_NAME = $gitName
		$env:GIT_COMMITTER_NAME = $gitName
		$ExtraArgs.AddRange([string[]]@('--env', 'GIT_AUTHOR_NAME', '--env', 'GIT_COMMITTER_NAME'))
	}
	if ($gitMail) {
		$env:GIT_AUTHOR_EMAIL = $gitMail
		$env:GIT_COMMITTER_EMAIL = $gitMail
		$ExtraArgs.AddRange([string[]]@('--env', 'GIT_AUTHOR_EMAIL', '--env', 'GIT_COMMITTER_EMAIL'))
	}
}

# Publish the OAuth callback ports on the host loopback only
if ($Login) {
	foreach ($port in $OAuthPorts) {
		$ExtraArgs.Add('--publish')
		$ExtraArgs.Add("127.0.0.1:${port}:${port}")
	}
	$ExtraArgs.AddRange([string[]]@('--env', 'PI_OAUTH_CALLBACK_HOST=0.0.0.0'))
}

# Optional limits and interactive mode
if ($Cpus) { $ExtraArgs.AddRange([string[]]@('--cpus', $Cpus)) }
$ExtraArgs.Add('--interactive')
if (-not [Console]::IsInputRedirected -and -not [Console]::IsOutputRedirected) {
	$ExtraArgs.Add('--tty')
}
if ($ShellMode) { $ExtraArgs.AddRange([string[]]@('--entrypoint', 'bash')) }

# Run the container
$runArgs = @(
	'run', '--rm',
	'--init',
	'--hostname', 'pi-docker',
	'--cap-drop', 'ALL',
	'--security-opt', 'no-new-privileges',
	'--read-only',
	'--memory', $Memory,
	'--pids-limit', $Pids,
	'--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=1g',
	'--tmpfs', "${ContainerHome}:rw,exec,nosuid,nodev,size=2g,mode=0700,uid=$TmpfsUid,gid=$TmpfsGid",
	'--mount', (Format-BindMount $StateDir "$ContainerHome/.pi"),
	'--tmpfs', "$ContainerHome/.pi/agent/sessions:rw,nosuid,nodev,size=1m,mode=0700,uid=$TmpfsUid,gid=$TmpfsGid",
	'--mount', (Format-BindMount $SessionDir "$ContainerHome/.pi/agent/sessions/$SessionSlug"),
	'--mount', (Format-BindMount $Cwd $WorkDir),
	'--workdir', $WorkDir,
	'--env', 'TERM',
	'--env', 'COLORTERM',
	'--env', 'TERM_PROGRAM',
	'--env', 'TERM_PROGRAM_VERSION'
) + $ExtraArgs.ToArray() + @($Image) + $PiArgs
& $Engine @runArgs
$status = $LASTEXITCODE

# Check what the session changed in the git metadata and in pi's state
# folder. A login run trusts the login it made.
Invoke-GitReview 'end'
if ($Login) { Invoke-StateTool 'trust-login' | Out-Null }
Invoke-StateReview 'end'
exit $status
