package app.vigil.security.update

import app.vigil.security.ui.screens.showUpdateBanner
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException
import java.net.SocketTimeoutException

class UpdateFeedbackTest {
    private val m = UpdateManifest(193,"2.46.13", PhoneUpdates.apk,"",100)
    @Test fun failuresStayVisibleOnHome() {
        assertTrue(showUpdateBanner(UpdateState.Error("offline"),193))
        assertTrue(showUpdateBanner(UpdateState.Checking,193))
        assertTrue(showUpdateBanner(UpdateState.Downloading(m,0f),193))
        assertTrue(showUpdateBanner(UpdateState.NeedsPermission(""),193))
        assertFalse(showUpdateBanner(UpdateState.Available(m),193))
        assertFalse(showUpdateBanner(UpdateState.Idle,193))
    }
    @Test fun actionableDownloadErrors() {
        fun message(s:String) = UpdateManager.downloadProblem(IOException(s))
        assertTrue(message("server returned HTTP 401").contains("pair this phone"))
        assertTrue(message("server returned HTTP 416").contains("restart"))
        assertTrue(message("server returned HTTP 503").contains("503"))
        assertTrue(message("ENOSPC").contains("storage"))
        assertTrue(UpdateManager.downloadProblem(SocketTimeoutException()).contains("timed out"))
        assertFalse(message("private-path").contains("private-path"))
    }
}
