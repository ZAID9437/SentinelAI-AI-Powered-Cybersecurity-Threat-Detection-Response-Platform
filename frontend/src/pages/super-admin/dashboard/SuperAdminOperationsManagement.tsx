import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../../app/context/AuthContext";
import {
  BarChart, Bar, LineChart, Line, PieChart, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, Legend, ResponsiveContainer
} from "recharts";
import {
  Users, ShieldAlert, ShieldCheck, ShieldX, Activity, RefreshCw, Cpu, Database,
  Download, CheckCircle, Shield, Eye, Check, AlertTriangle, X,
  ArrowUpRight, Clock, AlertOctagon, Mail, FileText, Key, Plus,
  ArrowRight, ShieldAlert as ShieldIcon
} from "lucide-react";

interface SuperAdminOpsProps {
  activeTab: string;
}

export default function SuperAdminOperationsManagement({ activeTab }: SuperAdminOpsProps) {
  const { token } = useAuth();
  const [tasks, setTasks] = useState<any[]>([]);
  const [admins, setAdmins] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" } | null>(null);

  // Form states for task assignment
  const [assigneeId, setAssigneeId] = useState("");
  const [taskName, setTaskName] = useState("");
  const [description, setDescription] = useState("");
  const [priority, setPriority] = useState("Medium");
  const [dueDate, setDueDate] = useState("");

  const showToast = (message: string, type: "success" | "error" = "success") => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 3500);
  };

  const loadData = async () => {
    try {
      setLoading(true);
      // Fetch all tasks
      const tasksRes = await fetch(`${API_BASE}/api/super-admin/operations/tasks`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (tasksRes.ok) {
        const tasksJson = await tasksRes.json();
        setTasks(tasksJson);
      }

      // Fetch admins / user leaderboard using daily-summary endpoint
      const summaryRes = await fetch(`${API_BASE}/api/admin/operations/daily-summary`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (summaryRes.ok) {
        const summaryJson = await summaryRes.json();
        if (summaryJson.teamPerformance) {
          setAdmins(summaryJson.teamPerformance);
        }
      }
    } catch (err: any) {
      console.error(err);
      showToast("Error retrieving operations telemetry.", "error");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (token) {
      loadData();
    }
  }, [token]);

  useEffect(() => {
    const handleRefresh = () => {
      loadData();
    };
    window.addEventListener("task-refresh", handleRefresh);
    window.addEventListener("realtime-event", handleRefresh);
    return () => {
      window.removeEventListener("task-refresh", handleRefresh);
      window.removeEventListener("realtime-event", handleRefresh);
    };
  }, []);

  const handleAssignTask = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!assigneeId || !taskName || !dueDate) {
      showToast("Please fill in all required assignment details.", "error");
      return;
    }

    try {
      setSubmitting(true);
      const res = await fetch(`${API_BASE}/api/super-admin/operations/tasks/create`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          admin_id: parseInt(assigneeId),
          task_name: taskName,
          description,
          priority,
          due_date: dueDate
        })
      });

      if (res.ok) {
        showToast("Task assigned to Admin successfully.");
        // Clear form
        setTaskName("");
        setDescription("");
        setDueDate("");
        setAssigneeId("");
        loadData();
      } else {
        const errJson = await res.json();
        throw new Error(errJson.detail || "Failed to assign task.");
      }
    } catch (err: any) {
      showToast(err.message, "error");
    } finally {
      setSubmitting(false);
    }
  };

  const handleApproveClose = async (taskId: number) => {
    try {
      const res = await fetch(`${API_BASE}/api/admin/operations/tasks/${taskId}/close`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });

      if (res.ok) {
        showToast("Task approved and marked as Closed.");
        loadData();
      } else {
        const errJson = await res.json();
        throw new Error(errJson.detail || "Failed to close task.");
      }
    } catch (err: any) {
      showToast(err.message, "error");
    }
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-32 space-y-4">
        <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin" />
        <p className="text-xs font-mono text-slate-500">Decrypting operations center queue stream...</p>
      </div>
    );
  }

  // Statistics Computations
  const totalTasks = tasks.length;
  const openTasks = tasks.filter(t => t.status === "Open").length;
  const acceptedTasks = tasks.filter(t => t.status === "Accepted").length;
  const inProgressTasks = tasks.filter(t => t.status === "In Progress").length;
  const pendingReviewTasks = tasks.filter(t => t.status === "Pending Review" || t.status === "Super Admin Review").length;
  const escalatedTasks = tasks.filter(t => t.status === "Escalated").length;
  const completedTasks = tasks.filter(t => t.status === "Closed" || t.status === "Completed").length;

  const priorityChartData = [
    { name: "Low", count: tasks.filter(t => t.priority === "Low").length },
    { name: "Medium", count: tasks.filter(t => t.priority === "Medium").length },
    { name: "High", count: tasks.filter(t => t.priority === "High").length },
    { name: "Critical", count: tasks.filter(t => t.priority === "Critical").length }
  ];

  const COLORS = ["#3b82f6", "#10b981", "#ef4444", "#a855f7", "#f59e0b"];

  return (
    <div className="space-y-6 text-slate-200">
      {/* Toast HUD */}
      {toast && (
        <div className={`fixed bottom-5 right-5 px-4 py-3 rounded-lg border shadow-2xl z-50 transition-all font-mono text-xs flex items-center gap-2 ${
          toast.type === "success" ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-400" : "bg-red-500/10 border-red-500/30 text-red-400"
        }`}>
          {toast.type === "success" ? <CheckCircle className="w-4 h-4" /> : <AlertTriangle className="w-4 h-4" />}
          <span>{toast.message}</span>
        </div>
      )}

      {/* View 1: Task Dashboard */}
      {activeTab === "sa-task-dashboard" && (
        <div className="space-y-6">
          <div className="bg-[#0F172A]/80 border border-slate-800 p-6 rounded-2xl glass-panel">
            <h2 className="text-xl font-bold text-slate-100">Operations Task Dashboard</h2>
            <p className="text-xs text-slate-400 font-mono mt-1">Real-time status tracking of all administrative incident assignments.</p>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-4">
            {[
              { label: "Total Tasks", val: totalTasks, color: "text-slate-300", icon: FileText },
              { label: "Open", val: openTasks, color: "text-blue-400", icon: Plus },
              { label: "Accepted", val: acceptedTasks, color: "text-cyan-400", icon: Check },
              { label: "In Progress", val: inProgressTasks, color: "text-purple-400", icon: Activity },
              { label: "Pending Review", val: pendingReviewTasks, color: "text-amber-400", icon: Clock },
              { label: "Escalated", val: escalatedTasks, color: "text-red-400", icon: ShieldAlert },
              { label: "Closed / Done", val: completedTasks, color: "text-emerald-400", icon: ShieldCheck }
            ].map((card, idx) => {
              const Icon = card.icon;
              return (
                <div key={idx} className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 text-center glass-panel">
                  <div className="flex justify-between items-center mb-1">
                    <span className="text-[9px] uppercase tracking-wider font-bold text-slate-500">{card.label}</span>
                    <Icon className={`w-3.5 h-3.5 ${card.color}`} />
                  </div>
                  <div className="text-2xl font-bold font-mono text-slate-100">{card.val}</div>
                </div>
              );
            })}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
              <h4 className="text-xs font-bold text-slate-400 uppercase tracking-wider">Task Priority Distribution</h4>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={priorityChartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155/30" />
                    <XAxis dataKey="name" stroke="#64748b" style={{ fontSize: "10px", fontFamily: "monospace" }} />
                    <YAxis stroke="#64748b" style={{ fontSize: "10px", fontFamily: "monospace" }} />
                    <ChartTooltip contentStyle={{ backgroundColor: "#0f172a", border: "1px solid #334155" }} />
                    <Bar dataKey="count" fill="#3b82f6" radius={[4, 4, 0, 0]}>
                      {priorityChartData.map((entry, index) => (
                        <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
              <h4 className="text-xs font-bold text-slate-400 uppercase tracking-wider">Workload Allocation by Admin</h4>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={admins}
                      cx="50%"
                      cy="50%"
                      innerRadius={60}
                      outerRadius={80}
                      paddingAngle={5}
                      dataKey="assigned"
                      nameKey="name"
                    >
                      {admins.map((entry, index) => (
                        <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                      ))}
                    </Pie>
                    <ChartTooltip contentStyle={{ backgroundColor: "#0f172a", border: "1px solid #334155" }} />
                    <Legend formatter={(value) => <span className="text-[10px] font-mono text-slate-400">{value}</span>} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* View 2: Assign Tasks */}
      {activeTab === "sa-assign-tasks" && (
        <div className="max-w-xl mx-auto p-6 rounded-2xl border border-slate-800 bg-[#0F172A]/80 glass-panel space-y-6">
          <div>
            <h2 className="text-xl font-bold text-slate-100">Assign Administrative SOC Task</h2>
            <p className="text-xs text-slate-400 mt-1">Spawn a critical threat investigation job and queue it for an active operator.</p>
          </div>

          <form onSubmit={handleAssignTask} className="space-y-4 font-mono text-xs text-slate-300">
            <div className="space-y-1.5">
              <label className="block text-[10px] font-bold uppercase text-slate-500">Select Operator (Assignee)</label>
              <select
                value={assigneeId}
                onChange={(e) => setAssigneeId(e.target.value)}
                required
                className="w-full h-10 px-3 rounded-lg border border-slate-800 bg-[#0F172A] text-slate-200 outline-none focus:border-cyan-500 transition-colors"
              >
                <option value="">-- Choose SOC Analyst --</option>
                {/* Dynamically list Bob and Sarah or load from DB */}
                <option value="2">Zaid Mansuri (Operator)</option>
                <option value="3">Admin Bob (Subnet 2)</option>
                <option value="4">Admin Sarah (Subnet 3)</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label className="block text-[10px] font-bold uppercase text-slate-500">Task Title</label>
              <input
                type="text"
                placeholder="e.g. Audit Open SSH Subnet Targets"
                value={taskName}
                onChange={(e) => setTaskName(e.target.value)}
                required
                className="w-full h-10 px-3 rounded-lg border border-slate-800 bg-[#0F172A] text-slate-200 outline-none focus:border-cyan-500 transition-colors"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-[10px] font-bold uppercase text-slate-500">Priority Level</label>
              <select
                value={priority}
                onChange={(e) => setPriority(e.target.value)}
                className="w-full h-10 px-3 rounded-lg border border-slate-800 bg-[#0F172A] text-slate-200 outline-none focus:border-cyan-500 transition-colors"
              >
                <option value="Low">Low Priority</option>
                <option value="Medium">Medium Priority</option>
                <option value="High">High Priority</option>
                <option value="Critical">Critical Priority</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label className="block text-[10px] font-bold uppercase text-slate-500">Due Date</label>
              <input
                type="date"
                value={dueDate}
                onChange={(e) => setDueDate(e.target.value)}
                required
                className="w-full h-10 px-3 rounded-lg border border-slate-800 bg-[#0F172A] text-slate-200 outline-none focus:border-cyan-500 transition-colors"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-[10px] font-bold uppercase text-slate-500">Investigation Details</label>
              <textarea
                rows={4}
                placeholder="Enter description, targets, CVEs, or mitigation guidelines..."
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                className="w-full p-3 rounded-lg border border-slate-800 bg-[#0F172A] text-slate-200 outline-none focus:border-cyan-500 transition-colors"
              />
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full h-10 rounded-lg bg-blue-600 hover:bg-blue-700 text-white font-bold transition-all cursor-pointer flex items-center justify-center gap-1.5"
            >
              {submitting ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
              Create Assignment
            </button>
          </form>
        </div>
      )}

      {/* View 3: Work Queue */}
      {activeTab === "sa-work-queue" && (
        <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <div className="flex justify-between items-center">
            <div>
              <h2 className="text-lg font-bold text-slate-100">Work Queue Triage Ledger</h2>
              <p className="text-xs text-slate-400 font-mono">Consolidated feed of task operations and approval closures.</p>
            </div>
            <button onClick={loadData} className="p-2 border border-slate-800 rounded-lg bg-slate-900 text-slate-400 hover:text-white">
              <RefreshCw className="w-4 h-4" />
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-500">
                  <th className="py-2.5 font-bold uppercase">Task ID</th>
                  <th className="py-2.5 font-bold uppercase">Task Name</th>
                  <th className="py-2.5 font-bold uppercase">Assignee</th>
                  <th className="py-2.5 font-bold uppercase">Source</th>
                  <th className="py-2.5 font-bold uppercase text-center">Priority</th>
                  <th className="py-2.5 font-bold uppercase text-center">Status</th>
                  <th className="py-2.5 font-bold uppercase text-right">Approval Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-850 text-slate-300">
                {tasks.map((task: any) => (
                  <tr key={task.id} className="hover:bg-slate-900/30 transition">
                    <td className="py-3 font-semibold text-slate-400">TSK-{task.id}</td>
                    <td className="py-3 font-medium text-slate-200">
                      <div>{task.task_name}</div>
                      {task.description && <div className="text-[9px] text-slate-500 mt-0.5 max-w-[250px] truncate">{task.description}</div>}
                    </td>
                    <td className="py-3 text-slate-300 font-bold">{task.assignee_fullname || task.assignee_username || `ID ${task.admin_id}`}</td>
                    <td className="py-3 text-slate-400">{task.source || "Super Admin"}</td>
                    <td className="py-3 text-center">
                      <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold ${
                        task.priority === "Critical" ? "bg-red-500/10 text-red-400 border border-red-500/20 animate-pulse" :
                        task.priority === "High" ? "bg-orange-500/10 text-orange-400 border border-orange-500/20" :
                        task.priority === "Medium" ? "bg-blue-500/10 text-blue-400 border border-blue-500/20" :
                        "bg-slate-800 text-slate-400"
                      }`}>{task.priority}</span>
                    </td>
                    <td className="py-3 text-center">
                      <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold ${
                        task.status === "Pending Review" || task.status === "Super Admin Review" ? "bg-amber-500/10 text-amber-400 border border-amber-500/20 animate-pulse" :
                        task.status === "Escalated" ? "bg-red-500/10 text-red-400 border border-red-500/20" :
                        task.status === "In Progress" ? "bg-purple-500/10 text-purple-400 border border-purple-500/20" :
                        task.status === "Closed" ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20" :
                        "bg-slate-800 text-slate-400"
                      }`}>{task.status}</span>
                    </td>
                    <td className="py-3 text-right">
                      {(task.status === "Pending Review" || task.status === "Super Admin Review") ? (
                        <button
                          onClick={() => handleApproveClose(task.id)}
                          className="px-2 py-1 rounded bg-emerald-600/20 text-emerald-400 border border-emerald-500/20 hover:bg-emerald-600 hover:text-white transition text-[9px] font-bold cursor-pointer"
                        >
                          Approve & Close
                        </button>
                      ) : (
                        <span className="text-[10px] text-slate-500 font-sans">-</span>
                      )}
                    </td>
                  </tr>
                ))}
                {tasks.length === 0 && (
                  <tr>
                    <td colSpan={7} className="text-center py-8 text-slate-500">No operations tasks registered.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* View 4: Escalations */}
      {activeTab === "sa-escalations" && (
        <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <div>
            <h2 className="text-lg font-bold text-slate-100">Critical Incident Escalations</h2>
            <p className="text-xs text-slate-400 font-mono">Tasks that have bypassed initial response layers and require Super Admin intervention.</p>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-500">
                  <th className="py-2.5 font-bold uppercase">Task ID</th>
                  <th className="py-2.5 font-bold uppercase">Task Name</th>
                  <th className="py-2.5 font-bold uppercase">Escalation Level</th>
                  <th className="py-2.5 font-bold uppercase">Assignee</th>
                  <th className="py-2.5 font-bold uppercase text-center">Priority</th>
                  <th className="py-2.5 font-bold uppercase text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-850 text-slate-300">
                {tasks.filter(t => t.status === "Escalated").map((task: any) => (
                  <tr key={task.id} className="hover:bg-slate-900/30 transition">
                    <td className="py-3 font-semibold text-slate-400">TSK-{task.id}</td>
                    <td className="py-3 font-medium text-slate-200">{task.task_name}</td>
                    <td className="py-3 text-red-400 font-bold flex items-center gap-1.5">
                      <AlertOctagon className="w-3.5 h-3.5 animate-pulse" />
                      <span>{task.escalation_level || "SOC Lead"}</span>
                    </td>
                    <td className="py-3 text-slate-300 font-bold">{task.assignee_fullname || task.assignee_username}</td>
                    <td className="py-3 text-center">
                      <span className="px-1.5 py-0.5 rounded text-[8px] font-bold bg-red-500/10 text-red-400 border border-red-500/20">{task.priority}</span>
                    </td>
                    <td className="py-3 text-right">
                      <button
                        onClick={() => handleApproveClose(task.id)}
                        className="px-2 py-1 rounded bg-emerald-600/20 text-emerald-400 border border-emerald-500/20 hover:bg-emerald-600 hover:text-white transition text-[9px] font-bold cursor-pointer"
                      >
                        Mitigate & Close
                      </button>
                    </td>
                  </tr>
                ))}
                {tasks.filter(t => t.status === "Escalated").length === 0 && (
                  <tr>
                    <td colSpan={6} className="text-center py-8 text-slate-500">No active escalations recorded.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* View 5: Team Performance */}
      {activeTab === "sa-team-performance" && (
        <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <div>
            <h2 className="text-lg font-bold text-slate-100">Team SLA & Response Performance</h2>
            <p className="text-xs text-slate-400 font-mono">SOC operator efficiency tracker and task response metrics.</p>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-500">
                  <th className="py-2.5 font-bold uppercase">Analyst Name</th>
                  <th className="py-2.5 font-bold uppercase text-center">Tasks Assigned</th>
                  <th className="py-2.5 font-bold uppercase text-center text-emerald-400">Completed</th>
                  <th className="py-2.5 font-bold uppercase text-center text-amber-400">Pending</th>
                  <th className="py-2.5 font-bold uppercase text-right">Avg Response Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-850 text-slate-300">
                {admins.map((row: any) => (
                  <tr key={row.name} className="hover:bg-slate-900/30 transition">
                    <td className="py-3 font-semibold text-slate-200">{row.name}</td>
                    <td className="py-3 text-center font-bold text-slate-400">{row.assigned}</td>
                    <td className="py-3 text-center font-bold text-emerald-400">{row.completed}</td>
                    <td className="py-3 text-center font-bold text-amber-400">{row.pending}</td>
                    <td className="py-3 text-right text-slate-300 font-bold">{row.avgResponse}</td>
                  </tr>
                ))}
                {admins.length === 0 && (
                  <tr>
                    <td colSpan={5} className="text-center py-8 text-slate-500">No active SLA performance logs registered.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
