% =====================================================================================
% 2x2 delegation rules (multi_task/FORMAL_2x2.md). Plain stratified Datalog, clingo syntax.
% Single source of truth: formal_check.py loads this file, and the implementation
% (prototype/policy_2x2.py, to be written) must load the same file, not a copy.
%
% Resources are typed terms r(Type, Name), e.g. r("Project","Phoenix"), r("Employee","Sara").
% A grant is a RELATION of (op, resource) pairs, not ops x projects.
%
% Three program parts:
%   base     derived task state (shared)
%   ingress  one NLIP message arriving at the Database Agent  -> iv/1  (ingress violations)
%   tool     one tool call inside a session bound to a task    -> tv/1  (tool-call violations)
% A message / call is allowed iff its part derives no violation.
%
% Input facts (written by the PEP from verified data; never by the LLM)
%   registry : task_state(T, open|closed)  task_exp(T, E)  opener(T, S)
%              reg_grant(T, O, R)  reg_hold(T, K, O, R)  reg_hold_until(T, K, O2, R2)
%              done(T, O, R)       (effects of calls of T that were allowed AND succeeded)
%              seen_jti(J)  now(N)  root_op(O)  root_res(R)
%   ingress  : has_token  sig_ok  mh_ok  msg_jti(J)  msg_exp(E)  msg_signer(S)
%              msg_tid(T) | msg_closes(T)
%              msg_grant(O, R)  msg_hold(K, O, R)  msg_hold_until(K, O2, R2)
%              (sig_ok / mh_ok are the RESULTS of the Ed25519 and SHA-256 checks in
%               delegation.verify_chain; Datalog does not do cryptography)
%   tool     : cur_task(T)  call(F)  call_arg(K, Name)  tool_effect(F, K, Type, O)
% =====================================================================================

#program base.
task(T)  :- task_state(T, _).
ended(T) :- task_state(T, closed).
ended(T) :- task_state(T, open), task_exp(T, E), now(N), N >= E.
open(T)  :- task_state(T, open), not ended(T).

% root authority = Cartesian product of the root block (the user's standing permissions)
root_grant(O, R) :- root_op(O), root_res(R).

% a hold of an open task is active until its `until` effect has been done BY THAT TASK
released(H, K)       :- reg_hold_until(H, K, O, R), done(H, O, R).
active_hold(H, O, R) :- open(H), reg_hold(H, K, O, R), not released(H, K).

#program ingress.
% --- results of the cryptographic checks (verify_chain) ---
iv(no_token)        :- not has_token.
iv(bad_signature)   :- has_token, not sig_ok.
iv(hash_mismatch)   :- has_token, sig_ok, not mh_ok.
iv(block_expired)   :- has_token, msg_exp(E), now(N), N >= E.
iv(replay(J))       :- has_token, msg_jti(J), seen_jti(J).
crypto_ok           :- has_token, sig_ok, mh_ok, not iv(block_expired), msg_jti(J), not seen_jti(J).

% --- attenuation: the delegation block may only narrow the root (pairs, holds, until) ---
iv(widen_grant(O, R))           :- msg_grant(O, R), not root_grant(O, R).
iv(widen_hold(O, R))            :- msg_hold(_, O, R), not root_grant(O, R).
iv(until_not_granted(K, O, R))  :- msg_hold_until(K, O, R), not msg_grant(O, R).

% --- task registry: open / continue / close ---
iv(no_tid)               :- has_token, not msg_tid(_), not msg_closes(_).
iv(tid_ended(T))         :- msg_tid(T), ended(T).
iv(policy_mismatch(T))   :- msg_tid(T), differs(T).
iv(close_unknown(T))     :- msg_closes(T), not open(T).
iv(close_not_opener(T))  :- msg_closes(T), open(T), opener(T, S), msg_signer(S2), S != S2.

% a message for an already open task must carry exactly the registered policy and signer
differs(T) :- msg_tid(T), open(T), msg_grant(O, R), not reg_grant(T, O, R).
differs(T) :- msg_tid(T), open(T), reg_grant(T, O, R), not msg_grant(O, R).
differs(T) :- msg_tid(T), open(T), msg_hold(K, O, R), not reg_hold(T, K, O, R).
differs(T) :- msg_tid(T), open(T), reg_hold(T, K, O, R), not msg_hold(K, O, R).
differs(T) :- msg_tid(T), open(T), msg_hold_until(K, O, R), not reg_hold_until(T, K, O, R).
differs(T) :- msg_tid(T), open(T), reg_hold_until(T, K, O, R), not msg_hold_until(K, O, R).
differs(T) :- msg_tid(T), open(T), opener(T, S), msg_signer(S2), S != S2.

#program tool.
% footprint: every (op, resource) the call touches, from the trusted tool annotation
fp(O, r(Ty, X)) :- call(F), tool_effect(F, K, Ty, O), call_arg(K, X).
known_tool(F)   :- tool_effect(F, _, _, _).
has_arg(K)      :- call_arg(K, _).

tv(unknown_tool(F))      :- call(F), not known_tool(F).
tv(missing_arg(F, K))    :- call(F), tool_effect(F, K, _, _), not has_arg(K).
tv(task_not_open(T))     :- call(_), cur_task(T), not open(T).
% isolation: EVERY effect must be in THIS task's grant (all-or-nothing per call)
tv(not_granted(T, O, R)) :- call(_), cur_task(T), fp(O, R), not reg_grant(T, O, R).
% shared holds: no active hold of ANY open task (this one included) may cover ANY effect
tv(held(H, O, R))        :- call(_), fp(O, R), active_hold(H, O, R).

#show iv/1.
#show tv/1.
#show crypto_ok/0.
