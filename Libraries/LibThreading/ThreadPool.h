/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/ByteString.h>
#include <AK/ConditionVariable.h>
#include <AK/Function.h>
#include <AK/Mutex.h>
#include <AK/Queue.h>
#include <AK/StringView.h>
#include <AK/Vector.h>
#include <AK/kmalloc.h>
#include <LibThreading/Thread.h>

namespace Threading {

class ThreadPool {
public:
    AK_ALLOC_WITH_KMALLOC;

    static ThreadPool& the();
    static ThreadPool& for_name_resolution();

    // The most workers the pool may have, which it starts as work comes in.
    size_t worker_count() const { return m_maximum_worker_count; }

    void submit(Function<void()>);

private:
    ThreadPool(size_t initial_worker_count, size_t maximum_worker_count, StringView name);

    void start_worker();
    intptr_t worker_thread_func();

    ByteString m_name;
    size_t m_maximum_worker_count { 0 };

    Mutex m_mutex;
    ConditionVariable m_condition { m_mutex };
    Queue<Function<void()>> m_work_queue;
    Vector<NonnullRefPtr<Thread>> m_threads;
    size_t m_idle_worker_count { 0 };
};

}
