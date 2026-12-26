use leptos::prelude::*;

/// In-app user guide. Written for someone who has never seen QuietKeep before:
/// plain steps in the order a new user meets them.
#[component]
pub fn GuidePanel() -> impl IntoView {
    view! {
        <section class="card">
            <h2>"What QuietKeep is"</h2>
            <p>
                "QuietKeep watches the Linux computers you own and tells you which ones need updates, which ones "
                "need a restart and what is happening with their Docker containers. It can also install updates "
                "when you tell it to. Everything stays on your network: there is no cloud service, no account "
                "and no telemetry."
            </p>
            <p>
                "QuietKeep talks to each computer through a small program called the agent that you install once "
                "on each machine. The connection is encrypted end to end and both sides prove who they are with "
                "their own keys, so nothing else on the network can pretend to be QuietKeep or the agent."
            </p>
        </section>

        <section class="card">
            <h2>"1. Install the agent on a computer"</h2>
            <p>
                "Before QuietKeep can manage a computer, the agent needs to be installed on it once. You only do "
                "this part again when the agent itself is updated."
            </p>
            <ol class="steps">
                <li>"Copy the agent package to the computer. The package is the file quietkeep-agent-install-VERSION.tar.gz and it contains the agent program, its installer and its service definition."</li>
                <li>"Unpack it: "<span class="mono">"tar xzf quietkeep-agent-install-*.tar.gz"</span></li>
                <li>"Run the installer as root: "<span class="mono">"sudo sh install-agent.sh"</span></li>
            </ol>
            <p>"The installer does five things, all visible in its output:"</p>
            <ol class="steps">
                <li>"Creates a quietkeep system user with no login and no password. The agent runs as this user."</li>
                <li>"Installs the agent program and starts it as a system service that comes back on every boot."</li>
                <li>"Allows exactly the patching commands through sudo and nothing else. The agent cannot run arbitrary commands as root."</li>
                <li>"Opens the agent port in the firewall if the computer has one active, limited to the network you install from."</li>
                <li>"Prints two things you need in the next steps: the agent fingerprint and a one-time enrollment token."</li>
            </ol>
            <p>
                "Keep the installer output open or save it. The token can be used once and stops existing after "
                "enrollment. If you lose it before enrolling, run "
                <span class="mono">"sudo quietkeep-agent --new-token"</span>
                " on the computer to make a fresh one."
            </p>
        </section>

        <section class="card">
            <h2>"2. Add the computer to QuietKeep"</h2>
            <ol class="steps">
                <li>"Open the Hosts page and click Add host."</li>
                <li>"Type a name you will recognize and the computer's address. An IP address always works; a name only works if this computer can resolve it."</li>
                <li>"Pick the package manager the computer uses: Debian or Ubuntu and Kali use apt, Proxmox hosts pick Proxmox and Arch picks pacman."</li>
                <li>"Leave Patch this host on unless you only want to watch this computer without ever changing it. Turn on Runs Docker if it has containers."</li>
            </ol>
            <p>
                "QuietKeep does not connect yet. Nothing happens until you verify the key in the next step, so a "
                "typing mistake in the address is harmless."
            </p>
        </section>

        <section class="card">
            <h2>"3. Verify the key"</h2>
            <p>
                "Click Verify key on the new host. QuietKeep connects once, reads the agent's identity key and "
                "shows you its fingerprint. Compare it with the fingerprint the installer printed, or run "
                <span class="mono">"cat /etc/quietkeep-agent/fingerprint"</span>
                " on the computer itself."
            </p>
            <p>
                "If the two fingerprints match, click Trust. If they do not match, cancel: either the address "
                "belongs to a different computer or something on the network is interfering. QuietKeep pins the "
                "fingerprint you trusted and refuses to connect if it ever changes, so a computer that gets "
                "rebuilt or replaced will always stop and ask before anything runs on it."
            </p>
        </section>

        <section class="card">
            <h2>"4. Enroll"</h2>
            <p>
                "Right after trusting, QuietKeep asks for the enrollment token. Paste the token from the installer "
                "output and confirm. The agent now permanently knows QuietKeep's own key and the token is "
                "destroyed. The host shows Access ready and the Agent installed column turns green after the "
                "first successful scan or test."
            </p>
            <p>
                "Enrollment is how the agent learns to trust this one copy of QuietKeep and no other. If you ever "
                "move QuietKeep to a new computer, hosts treat it as a stranger and you enroll again, which is "
                "exactly what you want."
            </p>
        </section>

        <section class="card">
            <h2>"5. Scanning"</h2>
            <p>
                "A scan is read-only: it lists waiting updates and whether a restart is needed and never changes "
                "anything. Scan one host from the Patches page or all of them with Scan trusted hosts. Scans can "
                "also run on their own: pick an interval under Settings and QuietKeep scans in the background "
                "while it is open or sitting in the tray."
            </p>
            <p>
                "The Dashboard shows the fleet at a glance and the host metrics pages show how each computer's "
                "processor, memory and disk have been doing over time."
            </p>
        </section>

        <section class="card">
            <h2>"6. Patching"</h2>
            <p>
                "On the Patches page every host shows its waiting updates. The buttons on each row:"
            </p>
            <ol class="steps">
                <li>"Patch installs the waiting updates. You always see the exact commands first and nothing runs until you confirm."</li>
                <li>"Install held appears when the distribution is holding updates back, usually because they need new dependencies or are being rolled out gradually."</li>
                <li>"Autoremove clears packages that were installed as dependencies and are no longer needed, such as old kernels. It is only clickable when there is something to remove."</li>
                <li>"Reboot restarts the computer. Use it when the Reboot column says one is needed, usually after a kernel update."</li>
            </ol>
            <p>
                "Patch all at the top updates every host that has waiting updates after one confirmation. Watch "
                "the first run before trusting it with the whole fleet."
            </p>
        </section>

        <section class="card">
            <h2>"7. Docker"</h2>
            <p>
                "Hosts marked as running Docker get their containers scanned along with everything else. The "
                "Docker page shows every container, whether its image has an update and whether a newer major "
                "version exists. Updating a compose project edits the compose file, keeps a backup of the "
                "original, pulls the new image and recreates the containers, and you see the steps before "
                "anything runs."
            </p>
            <p>
                "QuietKeep can also move a hand-made container into a generated compose file so it becomes "
                "updatable, pin an image to an exact build and clean up images no container uses anymore. When "
                "an update keeps a copy of the old container for rollback, the copy can be removed from the same "
                "page once the new one proves itself."
            </p>
            <p>
                "If the agent cannot write a compose file because it belongs to root or another user, the scan "
                "says so on the Docker page along with the one command that fixes it. The everyday questions "
                "below explain why QuietKeep works this way."
            </p>
        </section>

        <section class="card">
            <h2>"8. Security"</h2>
            <p>
                "The Security page matches your waiting updates and Docker images against two public vulnerability "
                "lists: the CISA catalog of vulnerabilities known to be exploited and the OSV database. Downloading "
                "those lists is one of only two times QuietKeep ever contacts the internet and it happens only "
                "after you allow it on that page. The other is the optional update check, which needs its own "
                "approval and is covered in the questions below. Nothing about your computers is ever sent anywhere."
            </p>
        </section>

        <section class="card">
            <h2>"How QuietKeep protects you"</h2>
            <ol class="steps">
                <li>"Every connection is encrypted and both sides prove their identity with keys. There are no passwords and no shared secrets to leak."</li>
                <li>"The agent only understands a fixed list of requests such as scan, patch or restart a container. There is no way to make it run an arbitrary command."</li>
                <li>"Root access is limited to the exact patching commands through a sudo rule the installer writes. Everything else the agent does runs as its own unprivileged user."</li>
                <li>"QuietKeep never opens a network port on the computer it runs on. It connects outward to the agents you enrolled and, only after you explicitly approve it on the Security or Settings page, to the public vulnerability lists or the release listing."</li>
                <li>"Keys are pinned. If a computer ever presents a different key, everything stops until you look at it and approve the change yourself."</li>
            </ol>
        </section>

        <section class="card">
            <h2>"Everyday questions"</h2>
            <p><strong>"A host shows a key changed warning."</strong></p>
            <p>
                "The computer is presenting a different agent key than the one you trusted. This is expected after "
                "reinstalling the operating system or wiping the agent's state folder. If you know why it changed, "
                "verify the key again and trust the new one. If you do not know why it changed, do not trust it "
                "until you have looked at the computer itself."
            </p>
            <p><strong>"A scan says the agent is unreachable."</strong></p>
            <p>
                "Check that the computer is on, that the service is running with "
                <span class="mono">"sudo systemctl status quietkeep-agent"</span>
                " and that the firewall still allows the agent port for the network QuietKeep is on."
            </p>
            <p><strong>"Removing a host."</strong></p>
            <p>
                "Delete it from the host list. To delete several hosts at once, tick the checkbox on each host "
                "row or the checkbox in the header row to select the whole list, then click Delete selected and "
                "type delete to confirm. Delete all hosts in the toolbar removes the entire fleet in one step and "
                "asks you to type delete all first. Either way the host trusted keys and scan results are removed "
                "while the history stays in the activity log. To fully remove the agent from the computer itself, "
                "stop and disable the quietkeep-agent service, delete its files and remove the quietkeep user. "
                "The agent never changes anything else on the computer."
            </p>
            <p><strong>"How do I know when a new version of QuietKeep is out?"</strong></p>
            <p>
                "The Settings page has an update check. It asks GitHub for the public release listing and tells "
                "you whether a newer version exists, nothing more. It never downloads and never installs. "
                "Downloading the package, verifying it against the published checksums and installing it stay "
                "manual and deliberate, done by you rather than by code, because an update channel that fetches "
                "and runs code on its own is exactly how supply chain attacks succeed. This is deliberate design, "
                "not a missing feature."
            </p>
            <p>
                "Nothing contacts anything until you approve it. The first time you press Check now, QuietKeep "
                "explains exactly what leaves the machine and asks for network approval. One plain HTTPS request "
                "to GitHub, no identifiers, no counters, nothing about your hosts. Without approval no check "
                "ever runs, manual or automatic. Approval can be withdrawn on the same page at any time and "
                "withdrawing also turns automatic checks off, because off means off."
            </p>
            <p>
                "The check is manual by default even after approval: press the button when you want to know. "
                "If you prefer, it can run once a day or once a week. When a newer version exists a small note "
                "appears in the sidebar at the bottom left, visible on every screen rather than only in "
                "settings, and it stays until you are current again. The note links to the release page and "
                "the rest is yours to verify and install."
            </p>
            <p><strong>"When and how do I update the agent?"</strong></p>
            <p>
                "Not with every release. The agent only needs updating when the release notes say a feature "
                "lives in the agent itself, because most changes are in the app alone. Mixed versions are safe: "
                "an older agent keeps working, it simply cannot provide data it does not know about and the app "
                "quietly goes without. One example is the compose file permission probe, which runs on the host "
                "and therefore needs the agent it first shipped with or newer."
            </p>
            <p>
                "Updating is the same motion as installing: copy the new agent package to the computer, unpack "
                "it and run the installer as root again. It replaces the program and restarts the service. The "
                "identity key, the trust and the enrollment all survive, so nothing needs to be redone in the "
                "app and the computer never needs re-enrolling."
            </p>
            <p><strong>"Image updates fail because QuietKeep cannot write the compose file."</strong></p>
            <p>
                "Compose files often belong to root or to whichever user created them and the agent runs as its "
                "own unprivileged user, so it cannot always write them. Two different problems can block it. The "
                "file itself may deny write permission. Or the path to it may be unreachable: a compose file "
                "inside a private home directory cannot even be read by the agent, because the home directory "
                "refuses traversal to anyone but its owner. When a scan finds either problem, the Docker page "
                "names the exact file and shows the command block that repairs it, computed on the host itself. "
                "The probe needs a current agent; older agents simply do not report it."
            </p>
            <p>
                "A typical block looks like: "
                <span class="mono">"sudo setfacl -m u:quietkeep:x /home/you && sudo chgrp quietkeep FILE && sudo chmod g+w FILE"</span>
                " with the paths replaced by the real ones shown. The first command appears only when a directory "
                "blocks traversal and it grants the quietkeep user alone the right to pass through that directory. "
                "It cannot list or read anything there; traversal only. The other two delegate write permission on "
                "the one file to the quietkeep group and nothing else. Run the block once per project, scan again "
                "and updates work from then on. Rare layouts with several blocking directories converge the same "
                "way: each scan recomputes what remains."
            </p>
            <p>
                "Backups live with the agent, not beside your files. Before changing anything the agent copies "
                "the original into its own backup directory, so updating a compose file never needs write "
                "permission on the project directory, only on the file itself. The update message names the "
                "backup path."
            </p>
            <p>
                "Why does QuietKeep not fix this itself? Two other designs were considered and rejected. The "
                "agent could get another sudo rule for writing compose files, but that would hand it a permanent "
                "write permission far beyond the one file and every added privilege is more attack surface if "
                "the agent is ever compromised. It could also write through the docker daemon itself, since the "
                "docker group is effectively root access, but relying on that violates the spirit of least "
                "privilege even though it does not violate the letter. Asking you to delegate access on exactly "
                "the paths you choose keeps the agent honest: it can never write anything you did not explicitly "
                "allow."
            </p>
        </section>
    }
}
