package dev.odskit.core

import android.app.Activity
import android.app.Application
import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.hardware.display.DisplayManager
import android.media.AudioManager
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Display
import android.view.MotionEvent
import android.view.Window

/**
 * Installs zero-mutation Window.Callback touch interception, 60Hz touch-gated IMU burst
 * collection, app-switch tracking, and AudioManager/DisplayManager APP scam context checks.
 */
class ODSActivityCollector(
    context: Context,
    private val sdk: ODSKit,
    private val enableBurstImu: Boolean = true,
) : Application.ActivityLifecycleCallbacks, SensorEventListener {

    private val appContext = context.applicationContext
    private val sensorManager = appContext.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
    private val audioManager = appContext.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
    private val displayManager = appContext.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager

    private val mainHandler = Handler(Looper.getMainLooper())
    private var imuActive = false
    private var lastAx = 0f
    private var lastAy = 0f
    private var lastAz = 0f

    private val sleepImuRunnable = Runnable { stopImu() }

    override fun onActivityResumed(activity: Activity) {
        val window = activity.window ?: return
        val existing = window.callback
        if (existing !is TouchInterceptingWindowCallback) {
            window.callback = TouchInterceptingWindowCallback(existing)
        }
        refreshScamContext()
    }

    override fun onActivityPaused(activity: Activity) {
        sdk.recordAppBackgroundSwitch()
        stopImu()
    }

    override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {}
    override fun onActivityStarted(activity: Activity) {}
    override fun onActivityStopped(activity: Activity) {}
    override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {}
    override fun onActivityDestroyed(activity: Activity) {}

    fun refreshScamContext() {
        val mode = audioManager?.mode ?: AudioManager.MODE_NORMAL
        val onCall = mode == AudioManager.MODE_IN_CALL || mode == AudioManager.MODE_IN_COMMUNICATION
        val virtualDisplayActive = displayManager?.displays?.any { d ->
            d.displayId != Display.DEFAULT_DISPLAY && (d.flags and Display.FLAG_PRESENTATION) == 0
        } ?: false
        sdk.updateScamContext(voiceCallActive = onCall, screenCaptured = virtualDisplayActive)
    }

    private fun wakeImuOnTouch(phase: Int) {
        if (!enableBurstImu || sensorManager == null) return
        mainHandler.removeCallbacks(sleepImuRunnable)
        if (!imuActive) {
            sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)?.let {
                sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_GAME)
            }
            sensorManager.getDefaultSensor(Sensor.TYPE_GYROSCOPE)?.let {
                sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_GAME)
            }
            imuActive = true
        }
        if (phase == 2 || phase == 3) {
            mainHandler.postDelayed(sleepImuRunnable, 500L)
        }
    }

    private fun stopImu() {
        if (imuActive) {
            sensorManager?.unregisterListener(this)
            imuActive = false
        }
    }

    override fun onSensorChanged(event: SensorEvent) {
        val tsUs = event.timestamp / 1000L
        when (event.sensor.type) {
            Sensor.TYPE_ACCELEROMETER -> {
                lastAx = event.values[0]
                lastAy = event.values[1]
                lastAz = event.values[2]
            }
            Sensor.TYPE_GYROSCOPE -> {
                sdk.recordImu(lastAx, lastAy, lastAz, event.values[0], event.values[1], event.values[2], tsUs)
            }
        }
    }

    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}

    private inner class TouchInterceptingWindowCallback(
        private val delegate: Window.Callback?,
    ) : Window.Callback by (delegate ?: NoopWindowCallback) {
        override fun dispatchTouchEvent(event: MotionEvent?): Boolean {
            if (event != null) {
                val phase = when (event.actionMasked) {
                    MotionEvent.ACTION_DOWN, MotionEvent.ACTION_POINTER_DOWN -> 0
                    MotionEvent.ACTION_MOVE -> 1
                    MotionEvent.ACTION_UP, MotionEvent.ACTION_POINTER_UP -> 2
                    MotionEvent.ACTION_CANCEL -> 3
                    else -> -1
                }
                if (phase >= 0) {
                    val idx = event.actionIndex
                    sdk.recordTouch(
                        pointerId = event.getPointerId(idx),
                        phase = phase,
                        x = event.getX(idx),
                        y = event.getY(idx),
                        pressure = event.getPressure(idx),
                        majorAxis = event.getTouchMajor(idx),
                        minorAxis = event.getTouchMinor(idx),
                        timestampUs = event.eventTime * 1000L,
                    )
                    wakeImuOnTouch(phase)
                }
            }
            return delegate?.dispatchTouchEvent(event) ?: false
        }
    }
}

private object NoopWindowCallback : Window.Callback {
    override fun dispatchKeyEvent(event: android.view.KeyEvent?) = false
    override fun dispatchKeyShortcutEvent(event: android.view.KeyEvent?) = false
    override fun dispatchTouchEvent(event: MotionEvent?) = false
    override fun dispatchTrackballEvent(event: MotionEvent?) = false
    override fun dispatchGenericMotionEvent(event: MotionEvent?) = false
    override fun dispatchPopulateAccessibilityEvent(event: android.view.accessibility.AccessibilityEvent?) = false
    override fun onCreatePanelView(featureId: Int): android.view.View? = null
    override fun onCreatePanelMenu(featureId: Int, menu: android.view.Menu) = false
    override fun onPreparePanel(featureId: Int, view: android.view.View?, menu: android.view.Menu) = false
    override fun onMenuOpened(featureId: Int, menu: android.view.Menu) = false
    override fun onMenuItemSelected(featureId: Int, item: android.view.MenuItem) = false
    override fun onWindowAttributesChanged(attrs: android.view.WindowManager.LayoutParams?) {}
    override fun onContentChanged() {}
    override fun onWindowFocusChanged(hasFocus: Boolean) {}
    override fun onAttachedToWindow() {}
    override fun onDetachedFromWindow() {}
    override fun onPanelClosed(featureId: Int, menu: android.view.Menu) {}
    override fun onSearchRequested() = false
    override fun onSearchRequested(searchEvent: android.view.SearchEvent?) = false
    override fun onWindowStartingActionMode(callback: android.view.ActionMode.Callback?): android.view.ActionMode? = null
    override fun onWindowStartingActionMode(callback: android.view.ActionMode.Callback?, type: Int): android.view.ActionMode? = null
    override fun onActionModeStarted(mode: android.view.ActionMode?) {}
    override fun onActionModeFinished(mode: android.view.ActionMode?) {}
}
