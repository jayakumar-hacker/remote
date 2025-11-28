#!/usr/bin/env python3
"""
Remote Linux Hardening Client
=============================
A secure client for remotely executing Linux system hardening operations.

Requirements:
    - Python 3.6+
    - paramiko library: pip install paramiko
    - ED25519 SSH key pair for passwordless authentication

Usage:
    python3 remote_hardening_client.py

Author: Security Operations Team
Version: 1.0.0
"""

import os
import sys
import time
import getpass
from pathlib import Path
from typing import List, Tuple, Optional, Dict
import tempfile
import shutil

try:
    import paramiko
except ImportError:
    print("ERROR: paramiko library is required.")
    print("Please install it using: pip install paramiko")
    sys.exit(1)


class Colors:
    """ANSI color codes for terminal output"""
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'


class RemoteHardeningClient:
    """
    Client for remotely executing Linux hardening operations via SSH.
    
    This client:
    - Connects to remote hosts using ED25519 SSH keys
    - Uploads hardening scripts and controller
    - Executes hardening operations remotely
    - Retrieves and displays logs
    - Provides comprehensive error handling
    """
    
    # Remote working directory where scripts will be uploaded
    REMOTE_WORK_DIR = "/tmp/remote_hardening"
    
    # Local files to upload (relative to current directory)
    LOCAL_FILES = [
        "hardening_controller.py",
        "scripts/scan.sh",
        "scripts/fix.sh",
        "scripts/rollback.sh",
        "scripts/report.sh"
    ]
    
    def __init__(self):
        """Initialize the remote hardening client"""
        self.ssh_client = None
        self.sftp_client = None
        self.remote_host = None
        self.username = None
        self.key_path = None
        
    def print_banner(self):
        """Display application banner"""
        banner = f"""
{Colors.OKCYAN}╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║        🔒 Remote Linux Hardening Client 🔒               ║
║                                                           ║
║     Secure remote system hardening via SSH               ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝{Colors.ENDC}
"""
        print(banner)
    
    def print_status(self, message: str, status: str = "info"):
        """
        Print formatted status message
        
        Args:
            message: Message to display
            status: Type of message (info, success, warning, error)
        """
        symbols = {
            "info": f"{Colors.OKBLUE}ℹ{Colors.ENDC}",
            "success": f"{Colors.OKGREEN}✓{Colors.ENDC}",
            "warning": f"{Colors.WARNING}⚠{Colors.ENDC}",
            "error": f"{Colors.FAIL}✗{Colors.ENDC}"
        }
        symbol = symbols.get(status, symbols["info"])
        print(f"{symbol} {message}")
    
    def get_user_input(self) -> Tuple[List[str], str, str, str]:
        """
        Interactively gather required information from user
        
        Returns:
            Tuple of (hosts, username, key_path, action)
        """
        print(f"\n{Colors.BOLD}Configuration Setup{Colors.ENDC}")
        print("=" * 60)
        
        # Get remote host(s)
        while True:
            host_input = input(f"\n{Colors.OKCYAN}Enter remote host IP(s){Colors.ENDC} (comma-separated for multiple): ").strip()
            if host_input:
                hosts = [h.strip() for h in host_input.split(',') if h.strip()]
                if hosts:
                    break
            print(f"{Colors.WARNING}Please enter at least one valid host IP{Colors.ENDC}")
        
        # Get username
        while True:
            username = input(f"\n{Colors.OKCYAN}Enter SSH username{Colors.ENDC}: ").strip()
            if username:
                break
            print(f"{Colors.WARNING}Username cannot be empty{Colors.ENDC}")
        
        # Get SSH key path
        default_key = os.path.expanduser("~/.ssh/id_ed25519")
        key_prompt = f"\n{Colors.OKCYAN}Enter path to ED25519 private key{Colors.ENDC} [{default_key}]: "
        key_path = input(key_prompt).strip() or default_key
        key_path = os.path.expanduser(key_path)
        
        # Validate key exists
        if not os.path.exists(key_path):
            self.print_status(f"SSH key not found at: {key_path}", "error")
            print(f"\n{Colors.WARNING}Please generate an ED25519 key pair using:{Colors.ENDC}")
            print(f"  ssh-keygen -t ed25519 -f {default_key}")
            print(f"  ssh-copy-id -i {default_key}.pub {username}@<host>")
            sys.exit(1)
        
        # Get action
        print(f"\n{Colors.BOLD}Available Actions:{Colors.ENDC}")
        actions = {
            "1": ("scan", "Scan system for security issues"),
            "2": ("fix", "Apply hardening fixes"),
            "3": ("rollback", "Rollback previous changes"),
            "4": ("report", "Generate security report")
        }
        
        for key, (action, description) in actions.items():
            print(f"  {key}. {action.upper():<10} - {description}")
        
        while True:
            choice = input(f"\n{Colors.OKCYAN}Select action{Colors.ENDC} [1-4]: ").strip()
            if choice in actions:
                action = actions[choice][0]
                break
            print(f"{Colors.WARNING}Please enter a valid choice (1-4){Colors.ENDC}")
        
        return hosts, username, key_path, action
    
    def validate_local_files(self) -> bool:
        """
        Validate that all required local files exist
        
        Returns:
            True if all files exist, False otherwise
        """
        self.print_status("Validating local files...", "info")
        
        missing_files = []
        for file_path in self.LOCAL_FILES:
            if not os.path.exists(file_path):
                missing_files.append(file_path)
        
        if missing_files:
            self.print_status("Missing required files:", "error")
            for file_path in missing_files:
                print(f"  - {file_path}")
            return False
        
        self.print_status(f"All {len(self.LOCAL_FILES)} required files found", "success")
        return True
    
    def connect_ssh(self, host: str, username: str, key_path: str) -> bool:
        """
        Establish SSH connection to remote host
        
        Args:
            host: Remote host IP or hostname
            username: SSH username
            key_path: Path to SSH private key
            
        Returns:
            True if connection successful, False otherwise
        """
        self.remote_host = host
        self.username = username
        self.key_path = key_path
        
        self.print_status(f"Connecting to {username}@{host}...", "info")
        
        try:
            # Create SSH client
            self.ssh_client = paramiko.SSHClient()
            self.ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            # Load private key
            try:
                private_key = paramiko.Ed25519Key.from_private_key_file(key_path)
            except Exception as e:
                self.print_status(f"Failed to load SSH key: {e}", "error")
                return False
            
            # Connect with timeout
            self.ssh_client.connect(
                hostname=host,
                username=username,
                pkey=private_key,
                timeout=10,
                banner_timeout=10
            )
            
            # Open SFTP session
            self.sftp_client = self.ssh_client.open_sftp()
            
            self.print_status(f"Successfully connected to {host}", "success")
            return True
            
        except paramiko.AuthenticationException:
            self.print_status("Authentication failed. Check your SSH key and permissions.", "error")
            return False
        except paramiko.SSHException as e:
            self.print_status(f"SSH connection failed: {e}", "error")
            return False
        except TimeoutError:
            self.print_status(f"Connection timeout. Host {host} may be unreachable.", "error")
            return False
        except Exception as e:
            self.print_status(f"Unexpected error: {e}", "error")
            return False
    
    def disconnect_ssh(self):
        """Close SSH and SFTP connections"""
        try:
            if self.sftp_client:
                self.sftp_client.close()
            if self.ssh_client:
                self.ssh_client.close()
            self.print_status("Disconnected from remote host", "info")
        except Exception as e:
            self.print_status(f"Error during disconnect: {e}", "warning")
    
    def execute_remote_command(self, command: str, timeout: int = 30) -> Tuple[int, str, str]:
        """
        Execute command on remote host
        
        Args:
            command: Command to execute
            timeout: Command timeout in seconds
            
        Returns:
            Tuple of (exit_code, stdout, stderr)
        """
        try:
            stdin, stdout, stderr = self.ssh_client.exec_command(command, timeout=timeout)
            exit_code = stdout.channel.recv_exit_status()
            
            stdout_text = stdout.read().decode('utf-8', errors='replace')
            stderr_text = stderr.read().decode('utf-8', errors='replace')
            
            return exit_code, stdout_text, stderr_text
            
        except Exception as e:
            return -1, "", str(e)
    
    def create_remote_directory(self) -> bool:
        """
        Create remote working directory
        
        Returns:
            True if successful, False otherwise
        """
        self.print_status(f"Creating remote directory: {self.REMOTE_WORK_DIR}", "info")
        
        # Create directory structure
        command = f"mkdir -p {self.REMOTE_WORK_DIR}/scripts && mkdir -p {self.REMOTE_WORK_DIR}/logs"
        exit_code, stdout, stderr = self.execute_remote_command(command)
        
        if exit_code == 0:
            self.print_status("Remote directory created successfully", "success")
            return True
        else:
            self.print_status(f"Failed to create remote directory: {stderr}", "error")
            return False
    
    def upload_files(self) -> bool:
        """
        Upload all required files to remote host
        
        Returns:
            True if all uploads successful, False otherwise
        """
        self.print_status("Uploading hardening files to remote host...", "info")
        
        try:
            for local_file in self.LOCAL_FILES:
                remote_file = f"{self.REMOTE_WORK_DIR}/{local_file}"
                
                # Ensure remote directory exists
                remote_dir = os.path.dirname(remote_file)
                try:
                    self.sftp_client.stat(remote_dir)
                except FileNotFoundError:
                    self.sftp_client.mkdir(remote_dir)
                
                # Upload file
                self.sftp_client.put(local_file, remote_file)
                print(f"  ✓ Uploaded: {local_file}")
                
                # Make scripts executable
                if local_file.endswith('.sh') or local_file.endswith('.py'):
                    self.sftp_client.chmod(remote_file, 0o755)
            
            self.print_status(f"All {len(self.LOCAL_FILES)} files uploaded successfully", "success")
            return True
            
        except Exception as e:
            self.print_status(f"File upload failed: {e}", "error")
            return False
    
    def execute_hardening(self, action: str) -> bool:
        """
        Execute hardening action on remote host
        
        Args:
            action: Hardening action (scan, fix, rollback, report)
            
        Returns:
            True if execution successful, False otherwise
        """
        self.print_status(f"Executing {action.upper()} operation on remote host...", "info")
        print(f"\n{Colors.BOLD}{'='*60}{Colors.ENDC}")
        
        # Build command to execute controller
        controller_path = f"{self.REMOTE_WORK_DIR}/hardening_controller.py"
        command = f"cd {self.REMOTE_WORK_DIR} && sudo python3 {controller_path} --action {action}"
        
        # Execute with extended timeout for fix operations
        timeout = 300 if action == "fix" else 60
        
        try:
            self.print_status(f"Running: {command}", "info")
            print(f"{Colors.BOLD}{'='*60}{Colors.ENDC}\n")
            
            exit_code, stdout, stderr = self.execute_remote_command(command, timeout=timeout)
            
            # Display output
            if stdout:
                print(f"{Colors.OKGREEN}Output:{Colors.ENDC}")
                print(stdout)
            
            if stderr:
                print(f"{Colors.WARNING}Errors/Warnings:{Colors.ENDC}")
                print(stderr)
            
            print(f"\n{Colors.BOLD}{'='*60}{Colors.ENDC}")
            
            if exit_code == 0:
                self.print_status(f"{action.upper()} operation completed successfully", "success")
                return True
            else:
                self.print_status(f"{action.upper()} operation failed with exit code {exit_code}", "error")
                return False
                
        except Exception as e:
            print(f"\n{Colors.BOLD}{'='*60}{Colors.ENDC}")
            self.print_status(f"Execution error: {e}", "error")
            return False
    
    def fetch_logs(self) -> bool:
        """
        Fetch log files from remote host
        
        Returns:
            True if logs retrieved successfully, False otherwise
        """
        self.print_status("Retrieving logs from remote host...", "info")
        
        # Create local logs directory
        local_log_dir = f"remote_logs_{self.remote_host}_{int(time.time())}"
        os.makedirs(local_log_dir, exist_ok=True)
        
        remote_log_dir = f"{self.REMOTE_WORK_DIR}/logs"
        
        try:
            # List remote log files
            command = f"ls -1 {remote_log_dir}/*.log 2>/dev/null || echo 'No logs found'"
            exit_code, stdout, stderr = self.execute_remote_command(command)
            
            if "No logs found" in stdout:
                self.print_status("No log files found on remote host", "warning")
                return True
            
            log_files = [f.strip() for f in stdout.split('\n') if f.strip()]
            
            # Download each log file
            for remote_log in log_files:
                log_filename = os.path.basename(remote_log)
                local_log = os.path.join(local_log_dir, log_filename)
                
                try:
                    self.sftp_client.get(remote_log, local_log)
                    print(f"  ✓ Downloaded: {log_filename}")
                except Exception as e:
                    self.print_status(f"Failed to download {log_filename}: {e}", "warning")
            
            self.print_status(f"Logs saved to: {local_log_dir}", "success")
            return True
            
        except Exception as e:
            self.print_status(f"Error retrieving logs: {e}", "error")
            return False
    
    def cleanup_remote(self) -> bool:
        """
        Clean up remote working directory (optional)
        
        Returns:
            True if cleanup successful, False otherwise
        """
        print(f"\n{Colors.OKCYAN}Clean up remote files?{Colors.ENDC} [y/N]: ", end='')
        response = input().strip().lower()
        
        if response == 'y':
            self.print_status("Cleaning up remote directory...", "info")
            command = f"rm -rf {self.REMOTE_WORK_DIR}"
            exit_code, stdout, stderr = self.execute_remote_command(command)
            
            if exit_code == 0:
                self.print_status("Remote cleanup completed", "success")
                return True
            else:
                self.print_status(f"Cleanup failed: {stderr}", "warning")
                return False
        else:
            self.print_status(f"Remote files preserved at: {self.REMOTE_WORK_DIR}", "info")
            return True
    
    def process_host(self, host: str, username: str, key_path: str, action: str) -> bool:
        """
        Process hardening operation for a single host
        
        Args:
            host: Remote host IP
            username: SSH username
            key_path: Path to SSH private key
            action: Hardening action to perform
            
        Returns:
            True if all operations successful, False otherwise
        """
        print(f"\n{Colors.BOLD}{'='*60}")
        print(f"Processing Host: {host}")
        print(f"{'='*60}{Colors.ENDC}\n")
        
        try:
            # Connect to remote host
            if not self.connect_ssh(host, username, key_path):
                return False
            
            # Create remote directory
            if not self.create_remote_directory():
                return False
            
            # Upload files
            if not self.upload_files():
                return False
            
            # Execute hardening
            if not self.execute_hardening(action):
                return False
            
            # Fetch logs
            self.fetch_logs()
            
            # Optional cleanup
            self.cleanup_remote()
            
            return True
            
        except Exception as e:
            self.print_status(f"Unexpected error processing {host}: {e}", "error")
            return False
            
        finally:
            self.disconnect_ssh()
    
    def run(self):
        """Main execution flow"""
        try:
            # Display banner
            self.print_banner()
            
            # Get user input
            hosts, username, key_path, action = self.get_user_input()
            
            # Validate local files
            if not self.validate_local_files():
                sys.exit(1)
            
            # Process each host
            successful_hosts = []
            failed_hosts = []
            
            for host in hosts:
                if self.process_host(host, username, key_path, action):
                    successful_hosts.append(host)
                else:
                    failed_hosts.append(host)
            
            # Final summary
            print(f"\n{Colors.BOLD}{'='*60}")
            print("Execution Summary")
            print(f"{'='*60}{Colors.ENDC}\n")
            
            print(f"{Colors.OKGREEN}✓ Successful:{Colors.ENDC} {len(successful_hosts)} host(s)")
            for host in successful_hosts:
                print(f"  - {host}")
            
            if failed_hosts:
                print(f"\n{Colors.FAIL}✗ Failed:{Colors.ENDC} {len(failed_hosts)} host(s)")
                for host in failed_hosts:
                    print(f"  - {host}")
            
            print(f"\n{Colors.OKCYAN}Thank you for using Remote Hardening Client!{Colors.ENDC}\n")
            
        except KeyboardInterrupt:
            print(f"\n\n{Colors.WARNING}Operation cancelled by user{Colors.ENDC}")
            sys.exit(0)
        except Exception as e:
            self.print_status(f"Fatal error: {e}", "error")
            sys.exit(1)


def main():
    """Entry point"""
    client = RemoteHardeningClient()
    client.run()


if __name__ == "__main__":
    main()
