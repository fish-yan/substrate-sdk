import Foundation
import Starscream

extension WebSocketEngine: WebSocketDelegate {
    public func websocketDidConnect(socket: WebSocketClient) {
        mutex.lock()
        defer { mutex.unlock() }

        guard isCurrentConnection(socket) else {
            logger?.debug("(\(chainName):\(selectedURL)) Ignoring connect event from stale socket")
            return
        }

        handleConnectedEvent()
    }

    public func websocketDidDisconnect(socket: WebSocketClient, error: Error?) {
        mutex.lock()
        defer { mutex.unlock() }

        guard isCurrentConnection(socket) else {
            logger?.debug("(\(chainName):\(selectedURL)) Ignoring disconnect event from stale socket")
            return
        }

        if let error = error {
            handleErrorEvent(error)
        } else {
            handleDisconnectedEvent(reason: "connection disconnected", code: CloseCode.normal.rawValue)
        }
    }

    public func websocketDidReceiveMessage(socket: WebSocketClient, text: String) {
        mutex.lock()
        defer { mutex.unlock() }

        guard isCurrentConnection(socket) else {
            logger?.debug("(\(chainName):\(selectedURL)) Ignoring text event from stale socket")
            return
        }

        handleTextEvent(string: text)
    }

    public func websocketDidReceiveData(socket: WebSocketClient, data: Data) {
        mutex.lock()
        defer { mutex.unlock() }

        guard isCurrentConnection(socket) else {
            logger?.debug("(\(chainName):\(selectedURL)) Ignoring data event from stale socket")
            return
        }

        handleBinaryEvent(data: data)
    }

    private func handleCancelled() {
        logger?.warning("(\(chainName):\(selectedURL)) Remote cancelled")

        switch state {
        case .connecting:
            resetConnection()

            let attempt = reconnectionAttempts[selectedURL] ?? 0
            scheduleReconnectionOrDisconnect(attempt + 1)
        case .connected:
            let cancelledRequests = resetInProgress()

            pingScheduler.cancel()

            resetConnection()
            scheduleReconnectionOrDisconnect(1)

            notify(
                requests: cancelledRequests,
                error: JSONRPCEngineError.clientCancelled
            )
        default:
            break
        }
    }

    private func handleErrorEvent(_ error: Error?) {
        if let error = error {
            logger?.error("(\(chainName):\(selectedURL)) Did receive error: \(error)")
        } else {
            logger?.error("(\(chainName):\(selectedURL)) Did receive unknown error")
        }

        switch state {
        case .connected:
            let cancelledRequests = resetInProgress()

            pingScheduler.cancel()

            resetConnection()
            startConnecting(0)

            notify(
                requests: cancelledRequests,
                error: JSONRPCEngineError.unknownError
            )
        case .connecting:
            resetConnection()

            let attempt = reconnectionAttempts[selectedURL] ?? 0
            scheduleReconnectionOrDisconnect(attempt + 1)
        default:
            break
        }
    }

    private func handleBinaryEvent(data: Data) {
        if let decodedString = String(data: data, encoding: .utf8) {
            logger?.debug("(\(chainName):\(selectedURL)) Did receive data: \(decodedString.prefix(1024))")
        }

        process(data: data)
    }

    private func handleTextEvent(string: String) {
        logger?.debug("(\(chainName):\(selectedURL)) Did receive text: \(string.prefix(1024))")
        if let data = string.data(using: .utf8) {
            process(data: data)
        } else {
            logger?.warning("(\(chainName):\(selectedURL)) Unsupported text event: \(string)")
        }
    }

    private func handleConnectedEvent() {
        logger?.debug("(\(chainName):\(selectedURL)) connection established")

        updateReconnectionAttempts(0, for: selectedURL)
        changeState(.connected(url: selectedURL))
        sendAllPendingRequests()

        schedulePingIfNeeded()
    }

    private func handleDisconnectedEvent(reason: String, code: UInt16) {
        logger?.warning("(\(chainName):\(selectedURL)) Disconnected with code \(code): \(reason)")

        switch state {
        case .connecting:
            let attempt = reconnectionAttempts[selectedURL] ?? 0
            scheduleReconnectionOrDisconnect(attempt + 1)
        case .connected:
            let cancelledRequests = resetInProgress()

            pingScheduler.cancel()

            scheduleReconnectionOrDisconnect(1)

            notify(
                requests: cancelledRequests,
                error: JSONRPCEngineError.remoteCancelled
            )
        default:
            break
        }
    }

    private func handlePing(data: Data?) {
        logger?.debug("(\(chainName):\(selectedURL)) Did receive ping: \((data ?? Data()).toHex())")

        switch state {
        case .connected:
            responseWebsocketPong(for: data)
        default:
            logger?.warning("(\(chainName):\(selectedURL)) Ping data received but not connected")
        }
    }
}

extension WebSocketEngine: ReachabilityListenerDelegate {
    public func didChangeReachability(by manager: ReachabilityManagerProtocol) {
        mutex.lock()

        if manager.isReachable, case .waitingReconnection = state {
            logger?.debug("(\(chainName):\(selectedURL)) Network became reachable, retrying connection")

            reconnectionScheduler.cancel()
            startConnecting(0)
        }

        mutex.unlock()
    }
}

extension WebSocketEngine: SchedulerDelegate {
    func didTrigger(scheduler: SchedulerProtocol) {
        mutex.lock()

        if scheduler === pingScheduler {
            handlePing(scheduler: scheduler)
        } else {
            handleReconnection(scheduler: scheduler)
        }

        mutex.unlock()
    }

    private func handleReconnection(scheduler _: SchedulerProtocol) {
        logger?.debug("(\(chainName):\(selectedURL)) Did trigger reconnection scheduler")

        if case .waitingReconnection = state {
            let attempt = reconnectionAttempts[selectedURL] ?? 0
            startConnecting(attempt)
        }
    }

    private func handlePing(scheduler _: SchedulerProtocol) {
        schedulePingIfNeeded()

        sendPing()
    }
}
