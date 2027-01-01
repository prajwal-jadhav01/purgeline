package io.github.prajwaljadhav01.purgeline;

import java.util.List;

/**
 * What a shred or expiry run did.
 *
 * @param shredded  keys destroyed in this run
 * @param onHold    keys that would have been destroyed but are under a legal hold
 */
public record ShredResult(List<ConsentKey> shredded, List<ConsentKey> onHold) {

    public boolean isEmpty() {
        return shredded.isEmpty() && onHold.isEmpty();
    }
}
