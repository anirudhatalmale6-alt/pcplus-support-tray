using System.IO.Pipes;
using System.Text;
using System.Text.Json;

namespace PCPlus.Core.IPC
{
    /// <summary>
    /// Secured named pipe client used by the Tray App.
    /// - Authenticates with the service on connect
    /// - Includes session token in all requests
    /// - Auto-reconnects and re-authenticates
    /// - Thread-safe request/response with timeout
    /// </summary>
    public class IpcClient : IDisposable
    {
        private NamedPipeClientStream? _pipe;
        private StreamReader? _reader;
        private StreamWriter? _writer;
        private readonly SemaphoreSlim _sendLock = new(1, 1);
        private readonly SemaphoreSlim _connectLock = new(1, 1);
        private CancellationTokenSource? _listenerCts;
        private Task? _listenerTask;
        private bool _disposed;

        // Session state
        private string _sessionToken = "";
        private SessionInfo? _session;

        // Pending request tracking
        private readonly Dictionary<string, TaskCompletionSource<IpcResponse>> _pendingRequests = new();
        private readonly object _pendingLock = new();

        public event Action<IpcNotification>? OnNotification;
        public event Action<bool>? OnConnectionChanged;
        public bool IsConnected => _pipe?.IsConnected ?? false;

        // The tray runs as the user and usually cannot write to ProgramData\PCPlusEndpoint\Logs (created by
        // the service), so user processes log to %LocalAppData%\PCPlusComputing\ipc_tray.log instead.
        private static readonly string _logPath = string.Equals(Environment.UserName, "SYSTEM", StringComparison.OrdinalIgnoreCase)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PCPlusEndpoint", "Logs", "ipc_debug.log")
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PCPlusComputing", "ipc_tray.log");

        private static void Log(string msg)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_logPath)!);
                File.AppendAllText(_logPath,
                    $"[{DateTime.Now:HH:mm:ss.fff}] {msg}{Environment.NewLine}");
            }
            catch { }
        }
        private void RaiseConnectionChanged(bool connected)
        {
            var handler = OnConnectionChanged;
            if (handler == null) return;
            _ = Task.Run(() =>
            {
                try { handler(connected); }
                catch (Exception ex) { Log($"OnConnectionChanged handler error: {ex.Message}"); }
            });
        }

        public bool IsAuthenticated => _session != null && _session.ExpiresAt > DateTime.UtcNow;
        public CommandPermission PermissionLevel => _session?.PermissionLevel ?? CommandPermission.ReadOnly;

        public async Task ConnectAsync(int timeoutMs = 5000)
        {
            Log($"ConnectAsync called. IsConnected={IsConnected}");
            if (IsConnected) return;

            if (!await _connectLock.WaitAsync(0))
            {
                Log("ConnectAsync: lock busy, skipping");
                return;
            }

            try
            {
                if (IsConnected) { Log("ConnectAsync: already connected after lock"); return; }

                _listenerCts?.Cancel();
                _pipe?.Dispose();
                _pipe = null;

                Log($"ConnectAsync: creating pipe to '{IpcProtocol.PIPE_NAME}'...");
                var newPipe = new NamedPipeClientStream(".", IpcProtocol.PIPE_NAME,
                    PipeDirection.InOut, PipeOptions.Asynchronous);

                await newPipe.ConnectAsync(timeoutMs);
                Log("ConnectAsync: pipe connected!");
                _pipe = newPipe;
                _reader = new StreamReader(_pipe, Encoding.UTF8);
                _writer = new StreamWriter(_pipe, new UTF8Encoding(false)) { AutoFlush = true };

                _listenerCts = new CancellationTokenSource();
                _listenerTask = ListenAsync(_listenerCts.Token);

                // Raise "connected" on the thread pool: a slow or UI-bound handler must never delay sign-in
                RaiseConnectionChanged(true);

                Log("ConnectAsync: authenticating...");
                var authResult = await AuthenticateAsync();
                Log($"ConnectAsync: auth result={authResult}, IsConnected={IsConnected}");
            }
            catch (Exception ex)
            {
                Log($"ConnectAsync FAILED: {ex.GetType().Name}: {ex.Message}");
                _pipe?.Dispose();
                _pipe = null;
                throw;
            }
            finally
            {
                _connectLock.Release();
            }
        }

        /// <summary>Authenticate with the service to get a session token.</summary>
        public async Task<bool> AuthenticateAsync()
        {
            var request = new IpcRequest
            {
                Type = IpcRequestType.Authenticate,
                Parameters = new()
                {
                    ["clientType"] = "tray",
                    ["version"] = typeof(IpcClient).Assembly.GetName().Version?.ToString(3) ?? "4.3.0",
                    ["user"] = Environment.UserName,
                    ["machine"] = Environment.MachineName
                }
            };

            // Send without session token (auth is exempt)
            var response = await SendRawRequestAsync(request);
            if (response.Success)
            {
                _session = response.GetData<SessionInfo>();
                if (_session != null)
                {
                    _sessionToken = _session.Token;
                    return true;
                }
            }
            return false;
        }

        public async Task<IpcResponse> SendRequestAsync(IpcRequest request, int timeoutMs = 10000)
        {
            if (!IsConnected)
            {
                try { await ConnectAsync(); }
                catch { return IpcResponse.Fail(request.Id, "Service not available"); }
            }

            // Attach session token
            request.SessionToken = _sessionToken;
            return await SendRawRequestAsync(request, timeoutMs);
        }

        private async Task<IpcResponse> SendRawRequestAsync(IpcRequest request, int timeoutMs = 10000)
        {
            if (!IsConnected)
                return IpcResponse.Fail(request.Id, "Not connected");

            var tcs = new TaskCompletionSource<IpcResponse>();

            lock (_pendingLock)
            {
                _pendingRequests[request.Id] = tcs;
            }

            try
            {
                var writer = _writer;
                if (writer == null)
                    return IpcResponse.Fail(request.Id, "Not connected (writer null)");

                var json = JsonSerializer.Serialize(request, IpcProtocol.JsonOptions);

                await _sendLock.WaitAsync();
                try
                {
                    await writer.WriteLineAsync(json);
                }
                finally
                {
                    _sendLock.Release();
                }

                using var cts = new CancellationTokenSource(timeoutMs);
                cts.Token.Register(() => tcs.TrySetResult(
                    IpcResponse.Fail(request.Id, "Request timed out")));

                var response = await tcs.Task;

                // If we get an unauthorized response, try re-authenticating once
                if (!response.Success && response.Message.Contains("Session expired"))
                {
                    if (await AuthenticateAsync())
                    {
                        // Retry the original request with new token
                        request.SessionToken = _sessionToken;
                        return await SendRawRequestAsync(request, timeoutMs);
                    }
                }

                return response;
            }
            catch (Exception ex)
            {
                Log($"SendRawRequest ERROR ({request.Type}): {ex.GetType().Name}: {ex.Message}");
                try { _pipe?.Dispose(); } catch { }
                _pipe = null;
                return IpcResponse.Fail(request.Id, $"IPC error: {ex.Message}");
            }
            finally
            {
                lock (_pendingLock)
                {
                    _pendingRequests.Remove(request.Id);
                }
            }
        }

        // Convenience methods for common requests
        public Task<IpcResponse> GetHealthSnapshotAsync() =>
            SendRequestAsync(new IpcRequest { Type = IpcRequestType.GetHealthSnapshot });

        public Task<IpcResponse> GetSecurityScoreAsync() =>
            SendRequestAsync(new IpcRequest { Type = IpcRequestType.GetSecurityScore });

        public Task<IpcResponse> RunSecurityScanAsync() =>
            SendRequestAsync(new IpcRequest { Type = IpcRequestType.RunSecurityScan }, 30000);

        public Task<IpcResponse> GetAllModuleStatusesAsync() =>
            SendRequestAsync(new IpcRequest { Type = IpcRequestType.GetAllModuleStatuses });

        public Task<IpcResponse> GetRecentAlertsAsync(int count = 20) =>
            SendRequestAsync(new IpcRequest
            {
                Type = IpcRequestType.GetRecentAlerts,
                Parameters = new() { ["count"] = count.ToString() }
            });

        public Task<IpcResponse> AcknowledgeAlertAsync(string alertId) =>
            SendRequestAsync(new IpcRequest
            {
                Type = IpcRequestType.AcknowledgeAlert,
                Parameters = new() { ["alertId"] = alertId }
            });

        public Task<IpcResponse> PingAsync() =>
            SendRequestAsync(new IpcRequest { Type = IpcRequestType.Ping }, 3000);

        /// <summary>Ask the service to check GitHub now and install a newer version if there is one.</summary>
        public Task<IpcResponse> CheckForUpdatesAsync() =>
            SendRequestAsync(new IpcRequest { Type = IpcRequestType.CheckForUpdates });

        public Task<IpcResponse> GetLicenseInfoAsync() =>
            SendRequestAsync(new IpcRequest { Type = IpcRequestType.GetLicenseInfo });

        public Task<IpcResponse> GetServiceStatusAsync() =>
            SendRequestAsync(new IpcRequest { Type = IpcRequestType.GetServiceStatus });

        public Task<IpcResponse> GetDnsStatsAsync() =>
            SendRequestAsync(new IpcRequest { Type = IpcRequestType.GetDnsStats }, 15000);

        public Task<IpcResponse> GetVulnerabilityStatsAsync() =>
            SendRequestAsync(new IpcRequest { Type = IpcRequestType.GetVulnerabilityStats }, 15000);

        public Task<IpcResponse> SendModuleCommandAsync(string moduleId, string action,
            Dictionary<string, string>? parameters = null) =>
            SendRequestAsync(new IpcRequest
            {
                Type = IpcRequestType.SendModuleCommand,
                ModuleId = moduleId,
                Action = action,
                Parameters = parameters ?? new()
            });

        private async Task ListenAsync(CancellationToken ct)
        {
            Log("ListenAsync: started");
            try
            {
                while (!ct.IsCancellationRequested && IsConnected)
                {
                    using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    readCts.CancelAfter(TimeSpan.FromSeconds(60));
                    string? line;
                    try
                    {
                        line = await _reader!.ReadLineAsync(readCts.Token);
                    }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                    {
                        Log("ListenAsync: 60s read timeout, checking pipe health");
                        if (!IsConnected) break;
                        continue;
                    }
                    if (line == null) { Log("ListenAsync: ReadLine returned null (pipe closed)"); break; }

                    Log($"ListenAsync: received {line.Length} chars");
                    ProcessMessage(line);
                }
                Log($"ListenAsync: loop exited. Cancelled={ct.IsCancellationRequested}, Connected={IsConnected}");
            }
            catch (OperationCanceledException) { Log("ListenAsync: cancelled"); }
            catch (Exception ex) { Log($"ListenAsync ERROR: {ex.GetType().Name}: {ex.Message}"); }
            finally
            {
                Log("ListenAsync: cleaning up, firing OnConnectionChanged(false)");
                _session = null;
                _sessionToken = "";
                try { _reader?.Dispose(); } catch { }
                try { _writer?.Dispose(); } catch { }
                try { _pipe?.Dispose(); } catch { }
                _pipe = null;
                _reader = null;
                _writer = null;
                RaiseConnectionChanged(false);
            }
        }

        private void ProcessMessage(string json)
        {
            try
            {
                // Try as response first
                if (json.Contains("\"requestId\""))
                {
                    var response = JsonSerializer.Deserialize<IpcResponse>(json, IpcProtocol.JsonOptions);
                    if (response != null && !string.IsNullOrEmpty(response.RequestId))
                    {
                        TaskCompletionSource<IpcResponse>? tcs;
                        lock (_pendingLock)
                        {
                            _pendingRequests.TryGetValue(response.RequestId, out tcs);
                        }
                        tcs?.TrySetResult(response);
                        return;
                    }
                }

                // Try as notification
                if (json.Contains("\"type\""))
                {
                    var notification = JsonSerializer.Deserialize<IpcNotification>(json, IpcProtocol.JsonOptions);
                    if (notification != null)
                    {
                        // Handle session expiry notification
                        if (notification.Type == IpcNotification.SESSION_EXPIRED)
                        {
                            _session = null;
                            _sessionToken = "";
                            _ = AuthenticateAsync();
                        }

                        OnNotification?.Invoke(notification);
                    }
                }
            }
            catch { }
        }

        public void Disconnect()
        {
            _listenerCts?.Cancel();
            _writer?.Dispose();
            _reader?.Dispose();
            _pipe?.Dispose();
            _pipe = null;
            _session = null;
            _sessionToken = "";
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            Disconnect();
            _sendLock.Dispose();
            _listenerCts?.Dispose();
        }
    }
}
