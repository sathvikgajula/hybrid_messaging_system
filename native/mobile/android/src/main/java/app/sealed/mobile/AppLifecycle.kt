package app.sealed.mobile

/** Process lifecycle boundaries for lock-on-background. No networking. */
class AppLifecycle {
    var unlocked: Boolean = false
        private set

    private var lockHandler: (() -> Unit)? = null

    fun onEnterBackground(handler: () -> Unit) {
        lockHandler = handler
    }

    fun markUnlocked() {
        unlocked = true
    }

    fun handleEnterBackground() {
        unlocked = false
        lockHandler?.invoke()
    }

    fun handleEnterForeground() {
        // Does not auto-unlock; UI must re-authenticate.
    }
}
