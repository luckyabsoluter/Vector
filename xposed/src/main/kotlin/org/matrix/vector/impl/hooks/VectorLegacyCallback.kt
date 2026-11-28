package org.matrix.vector.impl.hooks

import java.lang.reflect.Executable

/**
 * Callback state used by the legacy hook dispatcher.
 */
class VectorLegacyCallback<T : Executable>(
    val method: T,
    var thisObject: Any?,
    var args: Array<Any?>,
) {
    var result: Any? = null
        private set

    var throwable: Throwable? = null
        private set

    var isSkipped = false
        private set

    fun setResult(res: Any?) {
        result = res
        throwable = null
        isSkipped = true
    }

    fun setThrowable(t: Throwable?) {
        result = null
        throwable = t
        isSkipped = true
    }
}
