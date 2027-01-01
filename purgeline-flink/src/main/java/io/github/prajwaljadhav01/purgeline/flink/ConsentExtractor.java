package io.github.prajwaljadhav01.purgeline.flink;

import java.io.Serializable;

/** Tells the consent gate whose record this is and which purpose it is processed for. */
public interface ConsentExtractor<T> extends Serializable {

    String principalId(T record);

    String purposeId(T record);
}
